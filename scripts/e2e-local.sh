#!/usr/bin/env bash
# Offline end-to-end test: mock model server with a throw-away CA, then
# prove + verify with every TLSNotary mode. No API keys or secrets needed.
#
#   scripts/e2e-local.sh [BIN_DIR]     # default: target/release
set -euo pipefail

BIN_DIR="$(cd "${1:-target/release}" && pwd)"
WORK="$(mktemp -d)"
MODEL_PORT="${MODEL_PORT:-3443}"
NOTARY_PORT_E2E="${NOTARY_PORT_E2E:-7047}"
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  if [ "${KEEP_E2E:-0}" != 1 ]; then rm -rf "$WORK"; else echo "kept $WORK"; fi
}
trap cleanup EXIT
cd "$WORK"

wait_port() {
  for _ in $(seq 1 60); do
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
    sleep 0.5
  done
  echo "port $1 never opened" >&2
  return 1
}

# 1) Throw-away CA and a certificate for "localhost".
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout ca.key -out ca.pem -days 2 -subj "/CN=VET e2e CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout server.key -out server.csr -subj "/CN=localhost" 2>/dev/null
printf "subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n" > ext.cnf
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -out server.pem -days 2 -extfile ext.cnf 2>/dev/null
cat server.pem ca.pem > fullchain.pem

export MODEL_API_DOMAIN=localhost MODEL_API_PORT="$MODEL_PORT" MODEL_API_KEY=e2e-secret
export TLSN_EXTRA_ROOT_CA="$WORK/ca.pem"
export NO_PROXY="localhost,127.0.0.1${NO_PROXY:+,$NO_PROXY}" no_proxy="localhost,127.0.0.1"

# 2) Mock model server and a standalone notary.
MODEL_SERVER_TLS_CERT=fullchain.pem MODEL_SERVER_TLS_KEY=server.key \
  "$BIN_DIR/model-server" > model-server.log 2>&1 & PIDS+=($!)
"$BIN_DIR/notary" --listen 127.0.0.1 --port "$NOTARY_PORT_E2E" > notary.log 2>&1 & PIDS+=($!)
wait_port "$MODEL_PORT"
wait_port "$NOTARY_PORT_E2E"

run_case() {
  local name="$1" input="$2"; shift 2
  echo "=== $name"
  rm -rf proofs
  if ! printf "%b" "$input" | timeout 300 "$BIN_DIR/ai-passport" prove --model-id demo-gpt-4o-mini "$@" > "$name.log" 2>&1; then
    echo "prove failed:"; tail -40 "$name.log"; tail -20 notary.log; exit 1
  fi
  local n=0
  for proof in proofs/*.json; do
    [ -e "$proof" ] || break
    "$BIN_DIR/ai-passport" verify "$proof" --accept-key > "$name.verify.log" 2>&1 \
      || { echo "verify failed for $proof"; cat "$name.verify.log"; exit 1; }
    grep -q "Successfully verified" "$name.verify.log"
    n=$((n + 1))
  done
  echo "    $n proof(s) verified ($(du -ch proofs/*.json 2>/dev/null | tail -1 | cut -f1))"
}

run_case direct "hi\nexit\n" --prover direct
run_case tls-single-ephemeral "one\ntwo\nexit\n" --prover tls-single --notary-type ephemeral
run_case tls-per-message-ephemeral "one\ntwo\nexit\n" --prover tls-per-message --notary-type ephemeral
run_case tls-single-remote "one\nexit\n" --prover tls-single --notary-type remote_non_tls \
  --notary-domain localhost --notary-port "$NOTARY_PORT_E2E"
run_case tls-single-remote-eth "one\nexit\n" --prover tls-single --notary-type remote_non_tls \
  --notary-domain localhost --notary-port "$NOTARY_PORT_E2E" --notary-sig-alg secp256k1eth
grep -q "algorithm: secp256k1eth" tls-single-remote-eth.verify.log \
  || { echo "expected a secp256k1eth attestation"; cat tls-single-remote-eth.verify.log; exit 1; }

# Negative check: without the test CA the server certificate must not verify.
if TLSN_EXTRA_ROOT_CA= "$BIN_DIR/ai-passport" verify proofs/*.json --accept-key > neg.log 2>&1; then
  echo "verification unexpectedly succeeded without the test CA"; exit 1
fi
echo "=== all e2e cases passed"
