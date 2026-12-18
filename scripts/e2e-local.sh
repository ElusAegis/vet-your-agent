#!/usr/bin/env bash
# Offline end-to-end test: mock model server with a throw-away CA, then
# prove + verify with every TLSNotary mode. No API keys or secrets needed.
#
#   scripts/e2e-local.sh [BIN_DIR]     # default: target/release
set -euo pipefail

BIN_DIR="$(cd "${1:-target/release}" && pwd)"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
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
# The notary refuses to start without an explicit key...
rc=0; timeout 10 "$BIN_DIR/notary" --listen 127.0.0.1 --port "$NOTARY_PORT_E2E" > notary-nokey.log 2>&1 || rc=$?
[ "$rc" = 2 ] || { echo "notary without a signing key: expected usage error, got exit $rc"; exit 1; }
# ...so give it a fresh one (PKCS#8 PEM secp256k1).
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out notary.key 2>/dev/null
"$BIN_DIR/notary" --listen 127.0.0.1 --port "$NOTARY_PORT_E2E" --signing-key notary.key \
  > notary.log 2>&1 & PIDS+=($!)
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

# GUARD mode: the agent proves one Anthropic-shaped request per slot against
# the mock /v1/messages (which answers with a deterministic ```guard block),
# with the ephemeral notary signing secp256k1eth attestations.
guard_case() {
  echo "=== guard-agent-ephemeral-eth"
  local sp="$REPO/agent/guard/system-prompt.txt" sha
  sha="0x$(sha256sum "$sp" | cut -d' ' -f1)"
  # Public key of the ephemeral notary's fixture key (cli/fixtures).
  local notary_pub="0x037b48f19c139b6888fb5e383a4d72c2335186fd5858e7ae743ab4bf8e071b06e7"
  local dex="0x00000000000000000000000000000000000000d1"
  cat > aid.json <<JSON
{"version":"guard-aid/1","name":"veritrade-e2e",
 "model":{"server":"localhost","path":"/v1/messages","model":"demo-claude-guard"},
 "systemPromptSha256":"$sha","tools":[],"notaryKeys":["$notary_pub"],
 "actions":{"targets":["$dex"]}}
JSON
  cat > agent.toml <<TOML
mode = "guard"
rounds = 2
[model]
provider = "anthropic"
domain = "localhost"
port = $MODEL_PORT
[prover]
kind = "tls-single"
[notary]
mode = "ephemeral"
signature = "secp256k1eth"
[tools]
enabled = ["portfolio"]
[portfolio]
source = "simulated"
state_file = "guard-state/portfolio.json"
[[portfolio.assets]]
symbol = "USDC"
address = "0x00000000000000000000000000000000000000c1"
decimals = 6
amount = 10000.0
price_usd = 1.0
[[portfolio.assets]]
symbol = "WETH"
address = "0x00000000000000000000000000000000000000e1"
decimals = 18
amount = 1.0
price_usd = 2000.0
[guard]
aid = "aid.json"
system_prompt = "$sp"
chain_id = 31337
account = "0x00000000000000000000000000000000000000a1"
identity_registry = "0x00000000000000000000000000000000000000b1"
agent_id = "1"
target = "$dex"
slot = 100
block_number = 12
block_hash = "0x$(printf '%064d' 12)"
block_timestamp = 1700000000
out_dir = "guard-out"
TOML
  if ! timeout 600 "$BIN_DIR/agent" --config agent.toml > guard.log 2>&1; then
    echo "agent failed:"; tail -40 guard.log; exit 1
  fi
  for slot in 100 101; do
    local m="guard-out/slot-$slot/manifest.json" pres
    [ -f "$m" ] || { echo "missing $m"; tail -20 guard.log; exit 1; }
    jq -e '.envelope.intent.target == "'"$dex"'" and .chosenCandidate == "a1" and (.problems | length) == 0' "$m" > /dev/null \
      || { echo "unexpected manifest $m"; jq '{envelope, chosenCandidate, problems}' "$m"; exit 1; }
    pres="guard-out/slot-$slot/$(jq -r '.presentations[0]' "$m")"
    # The presentation must be signed by a key from aid.notaryKeys.
    "$BIN_DIR/ai-passport" verify "$pres" --expect-key "$(jq -r '.notaryKeys | join(",")' aid.json)" \
      > "guard-$slot.verify.log" 2>&1 \
      || { echo "verify failed for $pres"; cat "guard-$slot.verify.log"; exit 1; }
    grep -q "Successfully verified" "guard-$slot.verify.log"
    grep -q "algorithm: secp256k1eth" "guard-$slot.verify.log"
    # Disclosed request: GUARD-CONTEXT line (as in the manifest) and the system prompt;
    # disclosed response: the ```guard block.
    grep -qF "$(jq -r '.guardContextLine' "$m")" "guard-$slot.verify.log" \
      || { echo "GUARD-CONTEXT not disclosed"; exit 1; }
    grep -q '"system":"You are VeriTrade' "guard-$slot.verify.log" || { echo "system prompt not disclosed"; exit 1; }
    grep -qF '```guard' "guard-$slot.verify.log" || { echo "guard block not disclosed"; exit 1; }
  done
  # The simulated portfolio carried slot 100's swap into slot 101.
  jq -e '.portfolioBefore.positions | map(select(.symbol == "USDC"))[0].amount < 10000' \
    guard-out/slot-101/manifest.json > /dev/null || { echo "portfolio state not carried over"; exit 1; }
  # A decided slot is never re-decided.
  if "$BIN_DIR/agent" --config agent.toml --slot 100 --rounds 1 > guard-rerun.log 2>&1; then
    echo "re-deciding slot 100 unexpectedly succeeded"; exit 1
  fi
  grep -q "already decided" guard-rerun.log
  # And a key outside the AID is rejected.
  if "$BIN_DIR/ai-passport" verify "guard-out/slot-100/$(jq -r '.presentations[0]' guard-out/slot-100/manifest.json)" \
      --expect-key 0x02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa > guard-badkey.log 2>&1; then
    echo "verify accepted an unexpected notary key"; exit 1
  fi
  grep -q "not an expected notary key" guard-badkey.log
  echo "    2 slot(s) decided, presentations verified, guard blocks disclosed"
}
guard_case

# Trade mode: two rounds in one TLS session (replies must decrypt online).
echo "=== trade-agent-tls-single"
mkdir -p trade && (
  cd trade
  timeout 300 "$BIN_DIR/agent" --api-domain localhost --api-port "$MODEL_PORT" --model-provider openai \
    --model demo-gpt-3.5-turbo --tools portfolio --prover tls-single --rounds 2 > ../trade.log 2>&1 \
    || { echo "agent (trade) failed:"; tail -30 ../trade.log; exit 1; }
  "$BIN_DIR/ai-passport" verify proofs/*.json --accept-key > ../trade.verify.log 2>&1 \
    || { echo "verify failed"; cat ../trade.verify.log; exit 1; }
  grep -q "Successfully verified" ../trade.verify.log
)
echo "    1 proof(s) verified"

# Negative check: without the test CA the server certificate must not verify.
if TLSN_EXTRA_ROOT_CA= "$BIN_DIR/ai-passport" verify proofs/*.json --accept-key > neg.log 2>&1; then
  echo "verification unexpectedly succeeded without the test CA"; exit 1
fi
echo "=== all e2e cases passed"
