#!/usr/bin/env bash
# Offline end-to-end test: mock model server with a throw-away CA, then
# prove + verify with every TLSNotary mode. No API keys or secrets needed.
#
#   scripts/e2e-local.sh [BIN_DIR]     # default: target/release
#   MODEL_SERVER_CHUNKED=1 scripts/e2e-local.sh   # the mock answers in chunks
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

# GUARD mode (action envelope v1.1): the agent proves one Anthropic-shaped
# request per slot against the mock /v1/messages (which answers with a
# deterministic ```guard block). The main case uses the standalone notary with
# the fresh key generated above (secp256k1eth); the ephemeral notary signs with
# TLSNotary's public test key, so GUARD mode refuses it unless
# --insecure-test-notary, which the last case passes explicitly.
SP="$REPO/agent/guard/system-prompt.txt"
SP_SHA="0x$(sha256sum "$SP" | cut -d' ' -f1)"
DEX="0x00000000000000000000000000000000000000d1"
SWAP_SELECTOR="0xfe029156"   # swap(address,address,uint256,uint256)
TEST_NOTARY_PUB="0x037b48f19c139b6888fb5e383a4d72c2335186fd5858e7ae743ab4bf8e071b06e7"
NOTARY_PUB="$(grep -o 'pubkey: 0x[0-9a-f]*' notary.log | head -1 | cut -d' ' -f2)"
[ -n "$NOTARY_PUB" ] || { echo "notary did not print its public key"; cat notary.log; exit 1; }

# The swap policy of the main AID: USDC/WETH only, at most 5000 USDC or
# 2 WETH per swap, half the balance, 1% slippage.
SWAP_POLICY='{"tokens":["0x00000000000000000000000000000000000000c1","0x00000000000000000000000000000000000000e1"],
 "maxAmountIn":{"0x00000000000000000000000000000000000000c1":"5000000000","0x00000000000000000000000000000000000000e1":"2000000000000000000"},
 "maxSlippageBps":100,"maxFractionBps":5000}'

# write_aid FILE NOTARY_KEY [SELECTOR] [SWAP_POLICY_JSON]
write_aid() {
  local policy=""
  [ -z "${4:-}" ] || policy=",\"swapPolicy\":$4"
  cat > "$1" <<JSON
{"version":"guard-aid/1.1","name":"veritrade-e2e",
 "model":{"server":"localhost","path":"/v1/messages","model":"demo-claude-guard","temperature":0,"maxTokens":1024},
 "systemPromptSha256":"$SP_SHA","tools":[],"notaryKeys":["$2"],
 "freshness":{"maxStalenessSecs":300,"maxDecisionAgeSecs":600},
 "actions":{"targets":["$DEX"],"calls":[{"target":"$DEX","selector":"${3:-$SWAP_SELECTOR}"}]$policy}}
JSON
}

# write_agent_toml FILE AID NOTARY_TOML BLOCK_TIMESTAMP OUT_DIR STATE_FILE [EXTRA_GUARD_TOML]
write_agent_toml() {
  cat > "$1" <<TOML
mode = "guard"
rounds = 2
[model]
provider = "anthropic"
domain = "localhost"
port = $MODEL_PORT
[prover]
kind = "tls-single"
[notary]
$3
signature = "secp256k1eth"
[tools]
enabled = ["portfolio"]
[portfolio]
source = "simulated"
state_file = "$6"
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
aid = "$2"
system_prompt = "$SP"
chain_id = 31337
account = "0x00000000000000000000000000000000000000a1"
identity_registry = "0x00000000000000000000000000000000000000b1"
agent_id = "1"
target = "$DEX"
slot = 100
block_number = 12
block_hash = "0x$(printf '%064d' 12)"
block_timestamp = $4
out_dir = "$5"
${7:-}
TOML
}

# check_slot DIR SLOT EXPECTED_KEY: manifest accepted, presentation verifies
# with the key, and discloses everything but the API key.
check_slot() {
  local m="$1/slot-$2/manifest.json" pres log="$1-$2.verify.log"
  [ -f "$m" ] || { echo "missing $m"; exit 1; }
  jq -e '.accepted and .envelope.intent.target == "'"$DEX"'" and .chosenCandidate == "a1" and (.problems | length) == 0' "$m" > /dev/null \
    || { echo "unexpected manifest $m"; jq '{accepted, envelope, chosenCandidate, problems}' "$m"; exit 1; }
  [ "$(jq '.presentations | length' "$m")" = 1 ] || { echo "expected one presentation"; exit 1; }
  pres="$1/slot-$2/$(jq -r '.presentations[0]' "$m")"
  "$BIN_DIR/ai-passport" verify "$pres" --expect-key "$3" > "$log" 2>&1 \
    || { echo "verify failed for $pres"; cat "$log"; exit 1; }
  grep -q "Successfully verified" "$log"
  grep -q "algorithm: secp256k1eth" "$log"
  # Disclosed request: GUARD-CONTEXT (with blockNumber), system prompt, AID
  # temperature/max_tokens; only the x-api-key value is hidden.
  grep -qF "$(jq -r '.guardContextLine' "$m")" "$log" || { echo "GUARD-CONTEXT not disclosed"; exit 1; }
  grep -q ' blockNumber=12 inputCommitment=0x' "$log" || { echo "blockNumber missing"; exit 1; }
  grep -q '"system":"You are VeriTrade' "$log" || { echo "system prompt not disclosed"; exit 1; }
  grep -q '"temperature":0' "$log" && grep -q '"max_tokens":1024' "$log" \
    || { echo "temperature/max_tokens from the AID not in the request"; exit 1; }
  grep -q '^x-api-key: XXXXXXXXXX' "$log" || { echo "API key value not redacted"; exit 1; }
  [ "$(grep -c 'XXX' "$log")" = 1 ] || { echo "more than the API key is undisclosed"; grep -n XXX "$log"; exit 1; }
  # Disclosed response: headers and the ```guard block, or the chunk framing
  # up to the terminal chunk (a chunk boundary may split the block).
  if [ "${MODEL_SERVER_CHUNKED:-0}" = 1 ]; then
    grep -qi '^transfer-encoding: chunked' "$log" && grep -q $'^0\r$' "$log" \
      || { echo "chunk framing not disclosed"; exit 1; }
  else
    grep -qi '^content-length: ' "$log" && grep -qF '```guard' "$log" \
      || { echo "response not fully disclosed"; exit 1; }
  fi
  # The agent read the disclosed body.
  jq -e '(.usage.output_tokens > 0) and (.modelReply | contains("```guard"))' "$m" > /dev/null \
    || { echo "no usage or reply in $m"; exit 1; }
}

guard_case() {
  echo "=== guard-agent-remote-eth (fresh notary key $NOTARY_PUB)"
  write_aid aid.json "$NOTARY_PUB" "$SWAP_SELECTOR" "$SWAP_POLICY"
  write_agent_toml agent.toml aid.json "mode = \"remote_non_tls\"
domain = \"localhost\"
port = $NOTARY_PORT_E2E" "$(date +%s)" guard-out guard-state/portfolio.json
  if ! timeout 600 "$BIN_DIR/agent" --config agent.toml > guard.log 2>&1; then
    echo "agent failed:"; tail -40 guard.log; exit 1
  fi
  check_slot guard-out 100 "$NOTARY_PUB"
  check_slot guard-out 101 "$NOTARY_PUB"
  # The simulated portfolio carried slot 100's swap into slot 101.
  jq -e '.portfolioBefore.positions | map(select(.symbol == "USDC"))[0].amount < 10000' \
    guard-out/slot-101/manifest.json > /dev/null || { echo "portfolio state not carried over"; exit 1; }
  # A decided slot is never re-decided.
  if "$BIN_DIR/agent" --config agent.toml --slot 100 --rounds 1 > guard-rerun.log 2>&1; then
    echo "re-deciding slot 100 unexpectedly succeeded"; exit 1
  fi
  grep -q "already decided" guard-rerun.log
  # A key outside the AID is rejected.
  if "$BIN_DIR/ai-passport" verify "guard-out/slot-100/$(jq -r '.presentations[0]' guard-out/slot-100/manifest.json)" \
      --expect-key 0x02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa > guard-badkey.log 2>&1; then
    echo "verify accepted an unexpected notary key"; exit 1
  fi
  grep -q "not an expected notary key" guard-badkey.log
  echo "    2 slot(s) decided, presentations verified, everything but the API key disclosed"

  echo "=== guard-agent refusals"
  # A block older than aid.freshness.maxStalenessSecs is refused before proving.
  write_agent_toml agent-stale.toml aid.json "mode = \"remote_non_tls\"
domain = \"localhost\"
port = $NOTARY_PORT_E2E" "$(( $(date +%s) - 1000 ))" guard-stale guard-state/stale.json
  expect_agent_failure agent-stale.toml "maxStalenessSecs" --slot 300
  # The ephemeral (public test key) notary is refused without --insecure-test-notary.
  write_aid aid-test-key.json "$TEST_NOTARY_PUB"
  write_agent_toml agent-eph.toml aid-test-key.json 'mode = "ephemeral"' "$(date +%s)" guard-eph guard-state/eph.json
  expect_agent_failure agent-eph.toml "refuses the ephemeral notary" --rounds 1 --slot 200
  # An AID whose actions.calls does not include swap on the DEX is refused.
  write_aid aid-noswap.json "$NOTARY_PUB" 0xa9059cbb
  write_agent_toml agent-noswap.toml aid-noswap.json 'mode = "remote_non_tls"' "$(date +%s)" guard-noswap guard-state/noswap.json
  expect_agent_failure agent-noswap.toml "does not permit" --slot 400
  # The reviewer's menu (all of the balance, 100% slippage => swap(..., minOut=0))
  # is refused at startup, with and without a swap policy in the AID.
  local drain='fractions_bps = [10000]
slippage_bps = 10000'
  write_agent_toml agent-drain.toml aid.json 'mode = "remote_non_tls"' "$(date +%s)" guard-drain guard-state/drain.json "$drain"
  expect_agent_failure agent-drain.toml "GUARD mode refuses minOut = 0" --slot 500
  write_aid aid-nopolicy.json "$NOTARY_PUB"
  write_agent_toml agent-drain2.toml aid-nopolicy.json 'mode = "remote_non_tls"' "$(date +%s)" guard-drain2 guard-state/drain2.json "$drain"
  expect_agent_failure agent-drain2.toml "GUARD mode refuses minOut = 0" --slot 501
  # Within 100% slippage but past the policy: refused, not clamped.
  write_agent_toml agent-big.toml aid.json 'mode = "remote_non_tls"' "$(date +%s)" guard-big guard-state/big.json 'fractions_bps = [10000]
slippage_bps = 100'
  expect_agent_failure agent-big.toml "exceed aid.actions.swapPolicy.maxFractionBps 5000" --slot 502
  write_agent_toml agent-slip.toml aid.json 'mode = "remote_non_tls"' "$(date +%s)" guard-slip guard-state/slip.json 'slippage_bps = 500'
  expect_agent_failure agent-slip.toml "exceeds aid.actions.swapPolicy.maxSlippageBps 100" --slot 503
  for d in guard-drain guard-drain2 guard-big guard-slip; do
    [ ! -e "$d" ] || { echo "$d: a refused menu still produced output"; exit 1; }
  done
  # The mock rejects GUARD requests with extra keys or a second message.
  local body
  body='{"model":"m","system":"s","max_tokens":5,"temperature":0,"tools":[],"messages":[{"role":"user","content":"GUARD-CONTEXT x=1"}]}'
  [ "$(curl -s -o /dev/null -w '%{http_code}' --cacert ca.pem -H "x-api-key: $MODEL_API_KEY" \
      -H 'content-type: application/json' -d "$body" "https://localhost:$MODEL_PORT/v1/messages")" = 400 ] \
    || { echo "model-server accepted a GUARD request with tools"; exit 1; }
  echo "    stale block, test notary, disallowed call, draining/over-policy menus and malformed request refused"

  echo "=== guard-agent-ephemeral-insecure (--insecure-test-notary: public test key, local only)"
  if ! timeout 600 "$BIN_DIR/agent" --config agent-eph.toml --rounds 1 --slot 200 --insecure-test-notary \
      > guard-eph.log 2>&1; then
    echo "agent failed:"; tail -40 guard-eph.log; exit 1
  fi
  check_slot guard-eph 200 "$TEST_NOTARY_PUB"
  jq -e '.notary.insecureTestNotary' guard-eph/slot-200/manifest.json > /dev/null
  echo "    1 slot decided with the test notary (explicitly allowed)"
}

# expect_agent_failure TOML MESSAGE [ARGS...]
expect_agent_failure() {
  local toml="$1" msg="$2"; shift 2
  if timeout 300 "$BIN_DIR/agent" --config "$toml" "$@" > "$toml.log" 2>&1; then
    echo "agent with $toml unexpectedly succeeded"; exit 1
  fi
  grep -q "$msg" "$toml.log" || { echo "agent with $toml: expected '$msg'"; tail -20 "$toml.log"; exit 1; }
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
