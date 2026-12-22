#!/usr/bin/env bash
# Local end-to-end run of GUARD trace v2 (guard docs/FETCH.md, docs/guard-fetch.md): multi-step slots where the
# model asks for HTTPS fetches and local tools, every notarised step admitted once, in order, by the v1.5 notary.
#
#   anvil (stand-in GuardAccount + the guard repo's TraceVerifier, GuardMath, SmaVerifier), drand-local, a notary
#   with --session-log (TLS), the stand-in model server (scripted loop), guard-price-stub over HTTPS
#   (CoinGecko-shaped /simple/price and Polymarket-Gamma-shaped /markets, same throw-away CA as the model server).
#
#   slot 100: model -> fetch price -> model -> fetch market -> model -> compute pct_change (GuardMath, eth_call)
#             -> model -> guard block + memory
#   slot 101: same with the zk tool sma (Noir sma_v1, zk/sma/prove.sh; the proof is checked with
#             SmaVerifier.verify on anvil) after the account stored slot 100's memory (setMemory, standing in for
#             the outcome landing), and a refused fetch (host not allowed) as a status=error step
#   then:     the notary's feed lists the admitted steps; re-admitting a step is refused; guard-attester (guard
#             repo) checks each slot's bundle + presentations offline and agrees on traceRoot / inputCommitment.
#
#   scripts/e2e-guard-fetch.sh [BIN_DIR]    # default: target/release
#   GUARD_REPO (default ../guard): forge artifacts (forge build), zk/sma/prove.sh, attester/target/release
#   NO_ZK=1: skip slot 101's zk tool (no nargo/bb); NO_ATTESTER=1: skip the attester
#   needs Foundry (anvil, cast, forge), jq, openssl
set -euo pipefail

BIN_DIR="$(cd "${1:-target/release}" && pwd)"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
GUARD_REPO="$(cd "${GUARD_REPO:-$REPO/../guard}" && pwd)"
WORK="$(mktemp -d)"
MODEL_PORT="${MODEL_PORT:-3454}"
DATA_PORT="${DATA_PORT:-7443}"
NOTARY_PORT="${NOTARY_PORT:-7058}"
FEED_PORT="${FEED_PORT:-7059}"
ANVIL_PORT="${ANVIL_PORT:-8547}"
DRAND_PORT="${DRAND_PORT:-8082}"
export PATH="$PATH:$HOME/.foundry/bin"
for t in anvil cast forge jq openssl; do command -v "$t" > /dev/null || { echo "needs $t"; exit 1; }; done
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
die() { echo "FAIL: $*" >&2; exit 1; }

echo "=== setup: CA, model server, data stub (HTTPS), drand, anvil, notary"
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
start_model() { # MODEL_SERVER_GUARD_TOOL value
  [ -n "${MODEL_PID:-}" ] && { kill "$MODEL_PID" 2>/dev/null || true; wait "$MODEL_PID" 2>/dev/null || true; }
  MODEL_SERVER_GUARD_TOOL="$1" MODEL_SERVER_TLS_CERT=fullchain.pem MODEL_SERVER_TLS_KEY=server.key \
    "$BIN_DIR/model-server" >> model-server.log 2>&1 & MODEL_PID=$!; PIDS+=($MODEL_PID)
  wait_port "$MODEL_PORT"
}
DATA="https://localhost:$DATA_PORT"
"$BIN_DIR/guard-price-stub" --listen "127.0.0.1:$DATA_PORT" --usd 2500.12 --yes 0.62 \
  --tls-cert fullchain.pem --tls-key server.key > data-stub.log 2>&1 & PIDS+=($!)
wait_port "$DATA_PORT"
curl -sf --cacert ca.pem "$DATA/api/v3/simple/price?ids=ethereum&vs_currencies=usd" | jq -e '.ethereum.usd == 2500.12' > /dev/null \
  || die "data stub price"
curl -sf --cacert ca.pem "$DATA/markets?limit=1" | jq -e '.[0].outcomePrices == "[\"0.62\",\"0.38\"]"' > /dev/null \
  || die "data stub markets"
set_data() { curl -sf --cacert ca.pem -X POST "$DATA/set?$1" > /dev/null || die "data stub set $1"; }

"$BIN_DIR/drand-local" --listen "127.0.0.1:$DRAND_PORT" --period 3 --write-info drand-info.json \
  > drand.log 2>&1 & PIDS+=($!)
wait_port "$DRAND_PORT"

RPC="http://127.0.0.1:$ANVIL_PORT"
anvil --port "$ANVIL_PORT" --silent > anvil.log 2>&1 & PIDS+=($!)
wait_port "$ANVIL_PORT"
DEPLOYER_PK=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
# The stand-in GuardAccount of e2e-session-label.sh: storage slots 0..6 = sessionNotary, sessionHost, abortGrace,
# abortPenalty, reporterReward, nextSlot, paused.
ACCOUNT=0x00000000000000000000000000000000000000a1
MOCK_ACCOUNT_CODE=0x60003560e01c80639cfa8f021461002b578063448bdfd71461004f5780635c975abb1461005b57600080fd5b60005460005260015460205260025460405260035460605260045460805260a06000f35b60055460005260206000f35b60065460005260206000f3
cast rpc --rpc-url "$RPC" anvil_setCode "$ACCOUNT" "$MOCK_ACCOUNT_CODE" > /dev/null
cast rpc --rpc-url "$RPC" anvil_setBalance "$ACCOUNT" 0x56BC75E2D63100000 > /dev/null
cast rpc --rpc-url "$RPC" anvil_impersonateAccount "$ACCOUNT" > /dev/null
set_word() { cast rpc --rpc-url "$RPC" anvil_setStorageAt "$ACCOUNT" "$1" "$(cast to-uint256 "$2")" > /dev/null; }
as_account() { cast send -q --rpc-url "$RPC" --unlocked --from "$ACCOUNT" "$@" > /dev/null; }
export GUARD_HOST_KEY=0x4848484848484848484848484848484848484848484848484848484848484848
HOST_ADDR="$(cast wallet address --private-key "$GUARD_HOST_KEY")"
set_word 0x1 "$HOST_ADDR"

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out notary.key 2>/dev/null
start_notary() {
  "$BIN_DIR/notary" --listen 127.0.0.1 --port "$NOTARY_PORT" --signing-key notary.key \
    --tls-cert fullchain.pem --tls-key server.key \
    --session-log sessions.jsonl --session-rpc "$RPC" --session-feed "127.0.0.1:$FEED_PORT" \
    --allow-account "31337:$ACCOUNT" \
    --drand-url "http://127.0.0.1:$DRAND_PORT" --drand-chain drand-info.json --allow-test-beacon \
    >> notary.log 2>&1 & NOTARY_PID=$!; PIDS+=($NOTARY_PID)
  wait_port "$NOTARY_PORT"
}
start_notary
NOTARY_ADDR="$(grep -o 'SessionStart signer 0x[0-9a-f]*' notary.log | head -1 | cut -d' ' -f3)"
NOTARY_PUB="$(grep -o 'pubkey: 0x[0-9a-f]*' notary.log | head -1 | cut -d' ' -f2)"
set_word 0x0 "$NOTARY_ADDR"
FEED="http://127.0.0.1:$FEED_PORT"

echo "=== contracts (guard repo artifacts): TraceVerifier, GuardMath, SmaVerifier"
deploy() {
  (cd "$GUARD_REPO" && forge create --offline --broadcast --json --rpc-url "$RPC" --private-key "$DEPLOYER_PK" "$1") \
    2> "deploy-$(basename "${1%%:*}").err" | jq -r '.deployedTo // empty'
}
TV=$(deploy src/verifiers/TraceVerifier.sol:TraceVerifier); [ -n "$TV" ] || die "TraceVerifier deploy"
GM=$(deploy src/tools/GuardMath.sol:GuardMath); [ -n "$GM" ] || die "GuardMath deploy"
# SmaVerifier links two libraries: deploy them, splice their addresses into the artifact's bytecode, deploy that.
create_code() { cast send --rpc-url "$RPC" --private-key "$DEPLOYER_PK" --json --create "$1" | jq -r .contractAddress; }
SV_CODE=$(jq -r .bytecode.object "$GUARD_REPO/out/SmaVerifier.sol/SmaVerifier.json")
for lib in RelationsLib ZKTranscriptLib; do
  addr=$(create_code "$(jq -r .bytecode.object "$GUARD_REPO/out/SmaVerifier.sol/$lib.json")")
  [ -n "$addr" ] && [ "$addr" != null ] || die "$lib deploy"
  ph="__\$$(cast keccak "src/tools/SmaVerifier.sol:$lib" | cut -c3-36)\$__"
  SV_CODE=${SV_CODE//$ph/$(echo "${addr#0x}" | tr A-F a-f)}
done
case "$SV_CODE" in *__*) die "SmaVerifier: unlinked library left";; esac
SV=$(create_code "$SV_CODE"); [ -n "$SV" ] && [ "$SV" != null ] || die "SmaVerifier deploy"
echo "    TraceVerifier $TV, GuardMath $GM, SmaVerifier $SV"

SP="$REPO/agent/guard/system-prompt.fetch.txt"
SP_SHA="0x$(sha256sum "$SP" | cut -d' ' -f1)"
DEX="0x00000000000000000000000000000000000000d1"
cat > aid.json <<JSON
{"version":"guard-aid/1.1","name":"veritrade-fetch-e2e",
 "model":{"server":"localhost","path":"/v1/messages","model":"demo-claude-guard","temperature":0,"maxTokens":1024,"authHeaderValueLength":10},
 "systemPromptSha256":"$SP_SHA",
 "tools":[{"name":"pct_change","kind":"compute","target":"$GM","signature":"pctChange(int256,int256)","selector":"0x2e405215"},
          {"name":"sma","kind":"zk","verifier":"$SV","circuit":"sma_v1"}],
 "notaryKeys":["$NOTARY_PUB"],
 "freshness":{"maxStalenessSecs":300,"maxDecisionAgeSecs":600},
 "actions":{"targets":["$DEX"],"calls":[{"target":"$DEX","selector":"0xfe029156"}]},
 "trace":{"version":"guard.trace.v1","memory":{"maxBytes":1024},"steps":[
   {"name":"loop_budget","kind":"chain.read","target":"$TV","data":"0x1aee70b3<account>","toleranceBps":0,
    "words":[{"index":0,"format":"uint"}]}]},
 "fetch":{"allow":["localhost:$DATA_PORT"],"maxFetchesPerSlot":3,"maxSteps":8,"maxResponseBytes":4096,"extract":["json","text"]}}
JSON
cat > agent.toml <<TOML
mode = "guard"
rounds = 1
[model]
provider = "anthropic"
domain = "localhost"
port = $MODEL_PORT
[prover]
kind = "tls-single"
[notary]
mode = "remote"
domain = "localhost"
port = $NOTARY_PORT
signature = "secp256k1eth"
session_label = true
session_feed = "$FEED"
drand_chain = "drand-info.json"
allow_test_beacon = true
[tools]
enabled = ["portfolio"]
[portfolio]
source = "simulated"
state_file = "out/portfolio.json"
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
system_prompt = "$SP"
chain_id = 31337
account = "$ACCOUNT"
identity_registry = "0x00000000000000000000000000000000000000b1"
agent_id = "1"
target = "$DEX"
rpc_url = "$RPC"
trace_verifier = "$TV"
zk_prover = "$GUARD_REPO/zk/sma/prove.sh"
out_dir = "out"
TOML
"$BIN_DIR/agent" --config agent.toml --print-plan 2> print-plan.err | sed -n '/^{/,$p' > plan.json || { cat print-plan.err; die "print-plan"; }
PLAN=$(jq -r .planHash plan.json)
# The account configures its TraceVerifier (inner: any non-zero verifier; the agent only reads the config).
as_account "$TV" "configure(address,bytes32,uint64,uint32)" 0x000000000000000000000000000000000000dEaD "$PLAN" 300 1024
as_account "$TV" "setMaxLoopSteps(uint8)" 16
as_account "$TV" "setComputeTarget(address,bool)" "$GM" true
as_account "$TV" "setZkVerifier(address,bytes32)" "$SV" "$(cast keccak sma)"
echo "    planHash $PLAN; account configured (maxLoopSteps 16, compute target, zk verifier)"

run_slot() { # SLOT
  set_word 0x5 "$1"
  local t0; t0=$(date +%s%N)
  timeout 900 "$BIN_DIR/agent" --config agent.toml --slot "$1" > "agent-$1.log" 2>&1 \
    || { tail -40 "agent-$1.log"; tail -20 notary.log; tail -20 model-server.log; die "agent slot $1"; }
  echo "    agent run: $(( ($(date +%s%N) - t0) / 1000000 )) ms"
}
check_full() { # SLOT: every fetch step has a private presentation (0600), no model step has one
  local d="out/slot-$1" f s
  for s in $(jq -r '.loop[] | select(.kind == "fetch" and .step) | .step' "$d/trace-bundle.json"); do
    f="$d/step-$s.full.presentation.tlsn"
    [ -s "$f" ] && [ "$(ls -l "$f" | cut -c1-10)" = "-rw-------" ] || die "slot $1: private presentation of step $s"
  done
  for s in $(jq -r '.loop[] | select(.kind == "model") | .step' "$d/trace-bundle.json"); do
    [ ! -e "$d/step-$s.full.presentation.tlsn" ] || die "slot $1: model step $s has a private presentation"
  done
}
save_chain_data() { # SLOT: the trace's block header (JSON, RLP) and the contract addresses, while anvil runs
  local d="out/slot-$1" n
  n=$(jq -r .blockNumber "$d/trace-bundle.json")
  cast rpc --rpc-url "$RPC" eth_getBlockByNumber "$(cast to-hex "$n")" false | jq . > "$d/block-$n.json"
  cast block "$n" --raw --rpc-url "$RPC" > "$d/block-$n.rlp.hex"
  jq -n --arg account "$ACCOUNT" --arg tv "$TV" --arg gm "$GM" --arg sv "$SV" --arg dex "$DEX" \
    --arg notary "$NOTARY_ADDR" --arg pub "$NOTARY_PUB" --arg host "$HOST_ADDR" --arg plan "$PLAN" \
    '{chainId: 31337, account: $account, traceVerifier: $tv, guardMath: $gm, smaVerifier: $sv, actionTarget: $dex,
      notaryAddress: $notary, notaryPublicKey: $pub, hostAddress: $host, planHash: $plan}' > "$d/contracts.json"
}
show_loop() { # SLOT
  jq -r '.trace.loop[] | "      [\(.index)] \(.kind) \(.name) \(.status // "") step=\(.step // "-") \(.ms // "-") ms \((.result // "") | tostring | .[0:60])"' \
    "out/slot-$1/manifest.json"
}

echo "=== slot 100: price fetch, market fetch, compute tool (pct_change), decision"
start_model pct_change
run_slot 100
M=out/slot-100/manifest.json
B=out/slot-100/trace-bundle.json
jq -e '.accepted' "$M" > /dev/null || { jq '.problems' "$M"; die "slot 100 rejected"; }
show_loop 100
[ "$(jq -r '[.trace.loop[].kind] | join(",")' "$M")" = "model,fetch,model,fetch,model,compute,model" ] || die "slot 100 loop kinds"
jq -e '.version == "guard.trace.v2" and (.loop | length) == 7 and (.traceRoot | length) == 66' "$B" > /dev/null || die "bundle"
jq -e '.loop[1].result == "2500.12" and .loop[3].result == "\"[\\\"0.62\\\",\\\"0.38\\\"]\""' "$B" > /dev/null \
  || { jq '.loop[1,3]' "$B"; die "fetch results"; }
# pctChange(2500.12, 2500.12) = 0 bps (no memory yet: previous = current), re-run on anvil:
[ "$(jq -r '.loop[5].result' "$B")" = 0 ] || die "compute result"
[ "$(cast call "$GM" "$(jq -r '.loop[5].data' "$B")" --rpc-url "$RPC")" = "$(jq -r '.loop[5].seen' "$B")" ] || die "compute re-run"
for s in 0 1 2 3 4 5; do [ -s "out/slot-100/step-$s.presentation.tlsn" ] || die "missing step-$s presentation"; done
check_full 100
save_chain_data 100
STEPS=$(curl -sf "$FEED/sessions/31337/$ACCOUNT/100/steps")
[ "$(echo "$STEPS" | jq '.steps | length')" = 5 ] && [ "$(echo "$STEPS" | jq '.attestations | length')" = 6 ] \
  || { echo "$STEPS"; die "notary feed steps"; }
MEM=$(jq -r '.trace.newMemory' "$M")
echo "    decided: $(jq -c '.envelope | if .noAction then "no action" else .intent.target end' "$M"); memory \"$MEM\""
echo "    notary feed: steps 1..5 admitted, 6 attestation hashes; inputCommitment $(jq -r .trace.inputCommitment "$M")"

# The outcome landing would write the memory on chain; the account stands in for it here.
as_account "$TV" "setMemory(bytes)" "$(cast from-utf8 "$MEM")"

if [ "${NO_ZK:-0}" != 1 ]; then
  echo "=== slot 101: lower price, a refused fetch, zk tool (sma_v1, real proof), decision from memory"
  set_data "usd=2390.5&yes=0.41"
  # The market fetch goes to a host the AID does not allow: a status=error step without a session.
  export MODEL_SERVER_FETCH_MARKETS_URL="https://api.example.com/markets"
  start_model sma
  unset MODEL_SERVER_FETCH_MARKETS_URL
  run_slot 101
  M=out/slot-101/manifest.json
  B=out/slot-101/trace-bundle.json
  jq -e '.accepted' "$M" > /dev/null || { jq '.problems' "$M"; die "slot 101 rejected"; }
  show_loop 101
  [ "$(jq -r '[.trace.loop[].kind] | join(",")' "$M")" = "model,fetch,model,fetch,model,zk,model" ] || die "slot 101 loop kinds"
  jq -e '.loop[3].status == "error" and .loop[3].result == "host not allowed" and (.loop[3] | has("presentation") | not)' "$B" > /dev/null \
    || { jq '.loop[3]' "$B"; die "refused fetch step"; }
  # The memory came back (slot 100's note), the price fell: the mock buys the dip.
  jq -e '.memory | startswith("slot 100: saw price 2500.12")' "$B" > /dev/null || die "slot 100's memory not in slot 101's prompt"
  jq -e '.envelope.intent != null' "$M" > /dev/null || die "slot 101 should buy the dip"
  check_full 101
  save_chain_data 101
  # The zk proof verifies on chain: SmaVerifier.verify(proof, publicInputs ++ publicOutputs).
  Z=$(jq -c '.loop[5]' "$B")
  INS=$(echo "$Z" | jq -r '(.publicInputs + .publicOutputs) | join(",")')
  [ "$(cast call "$SV" "verify(bytes,bytes32[])(bool)" "$(echo "$Z" | jq -r .proof)" "[$INS]" --rpc-url "$RPC")" = true ] \
    || die "SmaVerifier.verify"
  echo "    sma($(echo "$Z" | jq -c '.request.args')) = $(echo "$Z" | jq -r .result); SmaVerifier.verify on anvil: true"
  echo "    decided: buy ($(jq -r '.chosenCandidate' "$M")); memory \"$(jq -r '.trace.newMemory' "$M")\""
fi

if [ "${NO_ATTESTER:-0}" != 1 ]; then
  echo "=== guard-attester (offline) over each slot's bundle and step presentations"
  ATT="$GUARD_REPO/attester/target/release/guard-attester"
  [ -x "$ATT" ] || die "build the attester: (cd $GUARD_REPO/attester && cargo build --release)"
  for slot in 100 $([ "${NO_ZK:-0}" != 1 ] && echo 101); do
    D=out/slot-$slot
    P0=$(jq -r '.presentations[0]' "$D/manifest.json")
    "$ATT" attest --offline --presentation "$D/$P0" --aid aid.json --trace-bundle "$D/trace-bundle.json" \
      --session-start "$D/session-start-31337-$ACCOUNT-$slot.json" \
      --drand-chain drand-info.json --allow-test-beacon --profile a --key "$DEPLOYER_PK" \
      --verifier 0x0000000000000000000000000000000000000001 --generation 1 > "attest-$slot.json" 2> "attest-$slot.err" \
      || { cat "attest-$slot.err"; die "attester refused slot $slot"; }
    A_IC=$(jq -r .trace.inputCommitment "attest-$slot.json")
    [ "$A_IC" = "$(jq -r .trace.inputCommitment "$D/manifest.json")" ] \
      && [ "$(jq -r .trace.traceRoot "attest-$slot.json")" = "$(jq -r .trace.traceRoot "$D/manifest.json")" ] \
      && jq -e '.trace.admission.chained and (.trace.loopSteps | length) == 7' "attest-$slot.json" > /dev/null \
      || { jq .trace "attest-$slot.json" | head -60; die "slot $slot: the attester disagrees"; }
    echo "    slot $slot: attested ($(jq -r '[.trace.loopSteps[].kind] | join(",")' "attest-$slot.json"));" \
      "admission chained over $(jq '.trace.admission.steps | length' "attest-$slot.json") notarised steps;" \
      "traceRoot and inputCommitment ($A_IC) match the agent's"
  done
fi
echo "=== a second run of slot 100 is refused"
if timeout 120 "$BIN_DIR/agent" --config agent.toml --slot 100 --force > agent-100-again.log 2>&1; then
  die "slot 100 ran twice"
fi
grep -q "slot already started" agent-100-again.log || { tail -20 agent-100-again.log; die "expected the notary's refusal"; }
echo "    refused: slot already started (the step chain hangs off step 0, which is admitted once)"

echo "=== all trace v2 e2e cases passed"
