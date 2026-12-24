#!/usr/bin/env bash
# Local end-to-end run of commit-first sessions (guard docs/SESSIONS.md, docs/guard-trading.md "Committed sessions")
# against an UNMODIFIED TLSNotary notary (stock-notary/):
#
#   anvil with 12 s slots and stand-in contracts (scripts/committed-stub), drand-local with a round 1, 4, 7 and 10 s
#   into each slot, stock-notary, the stand-in model server and guard-price-stub over HTTPS (throw-away CA).
#
#   slot 100: model -> fetch -> model -> fetch -> model -> compute (local) -> model -> guard block + memory; run REPEAT
#             times (slots 100, 101, ...)
#   then:     the same loop, but the model's guard block is no valid decision: the slot ends "void", exit code 0
#   then:     maxSteps leaves no room for the model's second fetch: void too; its first commitment misses its slot
#   then:     that slot again is refused; with no duty in the pool nothing is opened
#   at last:  the times and misses of all commitments
#
#   scripts/e2e-committed.sh [BIN_DIR]      # default: target/release
#   REPEAT=1 LEAD=3 (connect_lead_secs) BENCH=1 (only the first slots)
#   EVERY=run: commitment.every of the AID, one commitment for the model connection instead of one for each step.
#   RANDOM_FROM=beacon (told by the session log), blockhash or drand: commitment.random of the AID
#   STOCK_NOTARY_BIN: default stock-notary/target/release/stock-notary (cd stock-notary && cargo build --release)
#   KEEP_E2E=1 keeps the work directory; needs python3, jq, openssl, curl and Foundry (anvil, cast, forge)
set -euo pipefail

BIN_DIR="$(cd "${1:-target/release}" && pwd)"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
STOCK_NOTARY_BIN="${STOCK_NOTARY_BIN:-$REPO/stock-notary/target/release/stock-notary}"
WORK="$(mktemp -d)"
MODEL_PORT="${MODEL_PORT:-3455}"
DATA_PORT="${DATA_PORT:-7444}"
NOTARY_PORT="${NOTARY_PORT:-7060}"
DRAND_PORT="${DRAND_PORT:-8082}"
RPC_PORT="${RPC_PORT:-8548}"
LEAD="${LEAD:-3}"
REPEAT="${REPEAT:-1}"
RANDOM_FROM="${RANDOM_FROM:-beacon}"
EVERY="${EVERY:-step}"
# A run pays for the room of its one connection in advance: enough for this script's runs, not for all the AID allows.
case "$EVERY" in
  step) MAX_TOKENS=1024 SENT_KIB=64 RECV_KIB=64 ;;
  run) MAX_TOKENS=300 SENT_KIB="${SENT_KIB:-40}" RECV_KIB="${RECV_KIB:-12}" ;;
  *) echo "EVERY?"; exit 1 ;;
esac
case "$RANDOM_FROM" in beacon) SOURCE=1 ;; blockhash) SOURCE=2 ;; drand) SOURCE=3 ;; *) echo "RANDOM_FROM?"; exit 1 ;; esac
for t in python3 jq openssl curl anvil cast forge; do command -v "$t" > /dev/null || { echo "needs $t"; exit 1; }; done
[ -x "$STOCK_NOTARY_BIN" ] || { echo "no $STOCK_NOTARY_BIN: cd stock-notary && cargo build --release"; exit 1; }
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

echo "=== setup: CA, model server, data stub (HTTPS), stock notary, anvil, drand"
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
MODEL_SERVER_TLS_CERT=fullchain.pem MODEL_SERVER_TLS_KEY=server.key \
  "$BIN_DIR/model-server" > model-server.log 2>&1 & PIDS+=($!)
"$BIN_DIR/guard-price-stub" --listen "127.0.0.1:$DATA_PORT" --usd 2500.12 --yes 0.62 \
  --tls-cert fullchain.pem --tls-key server.key > data-stub.log 2>&1 & PIDS+=($!)

DEX=0x00000000000000000000000000000000000000d1
export GUARD_HOST_KEY=0x4848484848484848484848484848484848484848484848484848484848484848
OPERATOR=0x1999bec693cfc3ffa9727070f9e2b8091ec563bf # its address
DEPLOYER_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 # anvil's first
WINDOW=900
RPC="http://127.0.0.1:$RPC_PORT"
# Blocks have the time of their slot, and are made up to a second after it starts, as on L1.
anvil --port "$RPC_PORT" --block-time 12 --quiet > anvil.log 2>&1 & PIDS+=($!)
wait_port "$RPC_PORT"
cast rpc --rpc-url "$RPC" anvil_setBlockTimestampInterval 12 > /dev/null
cast rpc --rpc-url "$RPC" anvil_setBalance "$OPERATOR" 0xde0b6b3a7640000 > /dev/null
SLOT_GENESIS=$(cast block 0 -f timestamp --rpc-url "$RPC")
DRAND_GENESIS=$((SLOT_GENESIS + 1 - 1200))
"$BIN_DIR/drand-local" --listen "127.0.0.1:$DRAND_PORT" --period 3 --genesis "$DRAND_GENESIS" --write-info drand.json \
  > drand.log 2>&1 & PIDS+=($!)
wait_port "$DRAND_PORT"
deploy() { # CONTRACT ARGS...
  local name="$1"; shift
  forge create --root "$WORK" --contracts "$WORK/contracts" --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" --broadcast \
    --json "contracts/Stub.sol:$name" ${1:+--constructor-args "$@"} 2> forge.log | jq -r .deployedTo
}
mkdir contracts && cp "$REPO/scripts/committed-stub/Stub.sol" contracts/
POOL=$(deploy PoolStub) || { cat forge.log; die "deploying the pool stub"; }
SESSION_LOG=$(deploy SessionLogStub "$POOL" "$DRAND_GENESIS" 3 "$SOURCE") || { cat forge.log; die "deploying the session log stub"; }
ACCOUNT=$POOL VERIFIER=$POOL MATH=$POOL # one contract plays them all
PLAN=0x$(printf '%064d' 0)
open_slot() { # SLOT: the pool asks for it; sets SLOT_DIR
  local receipt
  receipt=$(cast send --json --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" "$POOL" 'open(uint64,uint64,address,bytes32)' \
    "$1" "$WINDOW" "$OPERATOR" "$PLAN")
  SLOT_DIR="out/slot-$1-block-$(($(jq -r .blockNumber <<< "$receipt")))"
}

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out notary.key 2>/dev/null
NOTARY_PUB="0x$(openssl ec -in notary.key -pubout -conv_form compressed -outform DER 2>/dev/null | tail -c 33 | od -An -v -tx1 | tr -d ' \n')"
"$STOCK_NOTARY_BIN" --listen "127.0.0.1:$NOTARY_PORT" --signing-key notary.key > notary.log 2>&1 & PIDS+=($!)
for p in "$MODEL_PORT" "$DATA_PORT" "$NOTARY_PORT"; do wait_port "$p"; done

configure() { # NAME CANDIDATE-JSON MAX-STEPS -> NAME.txt, NAME.aid.json, NAME.toml
  sed -e "s/@MAX_STEPS@/$3/; s/@MAX_FETCHES@/3/; s/@DATA_HOST@/localhost:$DATA_PORT/; s/@MEMORY_BYTES@/1024/" \
    -e "s|^CANDIDATE buy .*|CANDIDATE buy $2|; s/@BUY_USDC@/25/" -e '/^GUARD-TOOL sma /d' \
    "$REPO/agent/guard/system-prompt.zk.txt" > "$1.txt"
  cat > "$1.aid.json" <<JSON
{"version":"guard-aid/1.2","name":"committed-$1-e2e",
 "commitment":{"type":"ethereum","every":"$EVERY","random":"$RANDOM_FROM","firstStepSecs":180,"stepSecs":180},
 "model":{"server":"localhost","path":"/v1/messages","model":"demo-claude-guard","temperature":0,"maxTokens":$MAX_TOKENS,"authHeaderValueLength":10},
 "systemPromptSha256":"0x$(sha256sum "$1.txt" | cut -d' ' -f1)",
 "tools":[{"name":"pct_change","kind":"compute","target":"$MATH","signature":"pctChange(int256,int256)","selector":"0x2e405215"}],
 "notaryKeys":["$NOTARY_PUB"],
 "freshness":{"maxStalenessSecs":$WINDOW,"maxDecisionAgeSecs":$WINDOW},
 "actions":{"targets":["$DEX"],"calls":[{"target":"$DEX","selector":"0xfe029156"}]},
 "trace":{"version":"guard.trace.v1","memory":{"maxBytes":1024},"hostText":"none",
   "context":{"step":"clock","blockWord":1,"timeWord":2},"steps":[
   {"name":"clock","kind":"chain.read","target":"$POOL","data":"0xb228c8c1<account>","toleranceBps":0,
    "words":[{"index":0,"format":"uint"},{"index":1,"format":"uint"},{"index":2,"format":"uint"}]}]},
 "fetch":{"allow":["localhost:$DATA_PORT"],"maxFetchesPerSlot":3,"maxSteps":$3,"maxResponseBytes":4096,"extract":["json","text"],"disclose":"full"}}
JSON
  cat > "$1.toml" <<TOML
mode = "guard"
rounds = 1
[model]
provider = "anthropic"
domain = "localhost"
port = $MODEL_PORT
[prover]
kind = "tls-single"
[notary]
mode = "remote_non_tls"
domain = "127.0.0.1"
port = $NOTARY_PORT
signature = "secp256k1eth"
max_sent_kib = $SENT_KIB
max_recv_kib = $RECV_KIB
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
aid = "$1.aid.json"
system_prompt = "$1.txt"
chain_id = 31337
account = "$ACCOUNT"
identity_registry = "0x00000000000000000000000000000000000000b1"
agent_id = "1"
target = "$DEX"
rpc_url = "$RPC"
trace_verifier = "$VERIFIER"
out_dir = "out"
sessions = "committed"
pool = "$POOL"
session_log = "$SESSION_LOG"
drand_url = "http://127.0.0.1:$DRAND_PORT"
drand_chain_hash = "$(jq -r .hash drand.json)"
slot_genesis = $SLOT_GENESIS
event_log = "events.jsonl"
connect_lead_secs = $LEAD
TOML
}
W() { printf '%064x' "$1"; }
SWAP="0xfe029156$(W 0xc1)$(W 0xe1)$(W 25000000)$(W 1)" # swap(USDC, WETH, 25 USDC, minOut 1)
configure good "{\"intent\":{\"data\":\"$SWAP\",\"gasLimit\":200000,\"target\":\"$DEX\",\"value\":\"0\"}}" 8
configure void '{"intent":{"target":"the exchange"}}' 8
configure short '{"intent":{"target":"the exchange"}}' 4
open_slot 99 # a duty to plan with
plan_hash() { # CONFIG -> PLAN
  "$BIN_DIR/agent" --config "$1.toml" --allow-test-beacon --print-plan 2> print-plan.err | sed -n '/^{/,$p' > plan.json \
    || { cat print-plan.err; die "print-plan"; }
  PLAN=$(jq -r .planHash plan.json)
}

run_slot() { # SLOT CONFIG
  local t0 r=0; t0=$(date +%s%N)
  RUST_LOG=info timeout 900 "$BIN_DIR/agent" --config "$2.toml" --allow-test-beacon --slot "$1" > "agent-$1.log" 2>&1 || r=$?
  [ "$r" = 0 ] || { tail -40 "agent-$1.log"; tail -5 notary.log; die "agent slot $1: exit $r"; }
  echo "    agent run: $(( ($(date +%s%N) - t0) / 1000000 )) ms"
}
check_slot() { # VOID LOOP: bundle, manifest, presentations and commitments of SLOT_DIR
  local d="$SLOT_DIR" s=0 kind
  jq -e --argjson v "$1" '.void == $v' "$d/trace-bundle.json" > /dev/null || die "$d: bundle"
  jq -e --argjson v "$1" '.void == $v and .accepted and (.envelope == null) == $v' "$d/manifest.json" > /dev/null \
    || { jq '.accepted, .problems, .envelope' "$d/manifest.json"; die "$d: manifest"; }
  [ "$(jq -r '[.loop[].kind] | join(",")' "$d/trace-bundle.json")" = "$2" ] || die "$d: loop"
  for kind in ${2//,/ }; do
    [ "$kind" != compute ] || continue
    if [ "$EVERY" = run ] && [ $s != 0 ]; then
      # Pages have files of their own, model calls are in the one of the run.
      for file in step-$s.presentation.tlsn step-$s.full.presentation.tlsn page-$s.json; do
        [ "$kind" = fetch ] && { [ -s "$d/$file" ] || die "$d: no $file"; continue; }
        [ ! -e "$d/$file" ] || die "$d: $file for a model call"
      done
      s=$((s + 1))
      continue
    fi
    [ "$EVERY" = step ] || [ -s "$d/run.presentation.tlsn" ] || die "$d: no presentation of the run"
    [ "$EVERY" = run ] || [ -s "$d/step-$s.presentation.tlsn" ] || die "$d: no presentation of step $s"
    # The commitment on chain, and the random value, are those of the files.
    jq -r '.account, .question, .step, .commitment, .slotTime, .blockNumber, .random, .randomness' \
      "$d/commitment-$s.json" > c.txt
    { read -r account; read -r question; read -r step; read -r c; read -r time; read -r at; read -r random; read -r r; } < c.txt
    [ "$step $random" = "$s $RANDOM_FROM" ] || die "$d: step $s"
    if [ "$random" = drand ]; then
      at=$(jq -e 'select(.sigG1 | length == 258) | .round' "$d/drand-$s.json") || die "$d: drand $s"
    else
      # The contract has it one block after the agent.
      until [ "$(cast block-number --rpc-url "$RPC")" -gt $((at + 1)) ]; do sleep 1; done
      [ "$(cast call --rpc-url "$RPC" "$SESSION_LOG" 'randomness(address,uint256,uint32)(bytes32)' \
        "$account" "$question" "$s")" = "$r" ] || die "$d: random value of step $s"
    fi
    [ "$(cast call --rpc-url "$RPC" "$SESSION_LOG" 'commitments(address,uint256,uint32)(bytes32,uint64,uint64,uint8)' \
      "$account" "$question" "$s" | cut -d' ' -f1 | xargs)" = "$c $time $at $SOURCE" ] || die "$d: commitment of step $s"
    s=$((s + 1))
  done
  [ "$EVERY" = step ] || s=1
  [ ! -e "$d/commitment-$s.json" ] || die "$d: more than $s commitments"
}
report() { # the commitments of all slots
  python3 - "$LEAD" <<'PY'
import glob, json, statistics, sys

rows = [json.load(open(f)) for f in sorted(glob.glob("out/slot-*/commitment-*[0-9].json")) if ".try-" not in f]
keys = ["mpcSetup", "handshake", "connectToCommitment", "connectToRandom", "connectToRequest", "idle"]
print("    slotTime    step " + " ".join(f"{k:>20}" for k in keys) + "  misses     gas")
for r in rows:
    print(f"    {r['slotTime']} {r['step']:>5} " + " ".join(f"{r['timings'][k]:>20}" for k in keys), f"{r['misses']:>7} {r['gasUsed']:>7}")
for name, f in [("median", statistics.median), ("max", max)]:
    print(f"    {name:>16} " + " ".join(f"{f([r['timings'][k] for r in rows]):>20.0f}" for k in keys))
misses = sum(r["misses"] for r in rows)
print(f"    connect_lead_secs {sys.argv[1]}: {len(rows)} commitments, {misses} misses in {len(rows) + misses} tries (times in ms)")
PY
}
phase() { # how long after the start of its slot the next block is there
  local n; n=$(cast block-number --rpc-url "$RPC")
  while [ "$(cast block-number --rpc-url "$RPC")" = "$n" ]; do sleep 0.02; done
  echo "    block of slot $(cast block latest -f timestamp --rpc-url "$RPC") seen at $(date +%s.%3N)"
}
FULL=model,fetch,model,fetch,model,compute,model

echo "=== $REPEAT slot(s) from 100: 6 notarised steps each, one commitment for each $EVERY, connect_lead_secs $LEAD"
phase
plan_hash good
for ((i = 0; i < REPEAT; i++)); do
  open_slot $((100 + i))
  run_slot $((100 + i)) good
  check_slot false $FULL
done
phase
if [ "${BENCH:-0}" = 1 ]; then report; exit 0; fi

echo "=== the final reply is no valid decision: void"
open_slot 201
run_slot 201 void
check_slot true $FULL

echo "=== no room for the second fetch within maxSteps: void; the first commitment misses its slot"
plan_hash short
open_slot 202
( # once the first commitment is about to be sent: a block that is too expensive for it
  until [ -e "$SLOT_DIR/commitment-0.try-0.json" ]; do sleep 0.05; done
  cast rpc --rpc-url "$RPC" anvil_setNextBlockBaseFeePerGas 0x174876e800
) > /dev/null &
run_slot 202 short
[ "$(jq .misses "$SLOT_DIR/commitment-0.json")" = 1 ] || die "slot 202: expected one miss at step 0"
check_slot true model,fetch,model
grep -q "no room left" agent-202.log || die "slot 202 is void for another reason"

echo "=== refused: that slot again; a slot without a duty"
if timeout 60 "$BIN_DIR/agent" --config short.toml --allow-test-beacon --slot 202 --force > again.log 2>&1; then die "slot 202 ran twice"; fi
grep -q "cannot run again" again.log || { tail again.log; die "expected the refusal of --force"; }
issued=$(grep -c "attestation issued" notary.log)
cast send --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" "$POOL" 'close()' > /dev/null
if timeout 60 "$BIN_DIR/agent" --config good.toml --allow-test-beacon --slot 203 > none.log 2>&1; then die "a slot ran without a duty"; fi
grep -q "owes no answer" none.log || { tail none.log; die "expected: no duty"; }
[ "$(grep -c "attestation issued" notary.log)" = "$issued" ] || die "a session was opened without a duty"
jq -s -e --arg every "$EVERY" 'map(.kind) | unique - (if $every == "run" then ["announce"] else [] end)
  == ["commit", "connect", "decide", "random", "reply", "request", "signed", "value"]' events.jsonl > /dev/null || die "the event log"
report
echo "=== all committed-session cases passed"
