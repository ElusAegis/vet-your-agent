#!/usr/bin/env bash
# Local end-to-end run of commit-first sessions (guard docs/SESSIONS.md, docs/guard-trading.md "Committed sessions")
# against an UNMODIFIED TLSNotary notary (stock-notary/):
#
#   anvil with 12 s slots and stand-in contracts (scripts/committed-stub), drand-local with a round 1, 4, 7 and 10 s
#   into each slot, stock-notary, the stand-in model server and guard-price-stub over HTTPS (throw-away CA).
#
#   slot 100: model -> fetch -> model -> fetch -> model -> compute (local) -> model: buy, and a note; run REPEAT
#             times (slots 100, 101, ...)
#   then:     the same loop, but the model ends with a word that the AID does not know: the slot ends "void", exit code 0
#   then:     maxSteps leaves no room for the model's second fetch: void too; its first commitment misses its slot
#   then:     that slot again is refused; with no duty in the pool nothing is opened
#   at last:  the times and misses of all commitments
#
#   scripts/e2e-committed.sh [BIN_DIR]      # default: target/release
#   REPEAT=1 LEAD=3 (connect_lead_secs) BENCH=1 (only the first slots)
#   RANDOM_FROM=beacon (told by the session log), blockhash or drand: commit.with of the AID (ethereum, ethereum-blockhash or drand)
#   STOCK_NOTARY_BIN: default stock-notary/target/release/stock-notary (cd stock-notary && cargo build --release)
#   KEEP_E2E=1 keeps the work directory; needs jq, openssl, curl and Foundry (anvil, cast, forge)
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
case "$RANDOM_FROM" in
  beacon) SOURCE=1 COMMIT_WITH=ethereum ;;
  blockhash) SOURCE=2 COMMIT_WITH=ethereum-blockhash ;;
  drand) SOURCE=3 COMMIT_WITH=drand ;;
  *) echo "RANDOM_FROM?"; exit 1 ;;
esac
for t in jq openssl curl anvil cast forge; do command -v "$t" > /dev/null || { echo "needs $t"; exit 1; }; done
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
export MODEL_API_DOMAIN=localhost MODEL_API_PORT="$MODEL_PORT"
export MODEL_API_KEY=$(printf 'e2e-secret%098d' 0) # as long as every key that the AID format knows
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
deploy() { # CONTRACT ARGS... -> its address, in lower case as an AID has it
  local name="$1"; shift
  forge create --root "$WORK" --contracts "$WORK/contracts" --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" --broadcast \
    --json "contracts/Stub.sol:$name" ${1:+--constructor-args "$@"} 2> forge.log | jq -r '.deployedTo | ascii_downcase'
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

PRICE_PATH="/api/v3/simple/price?ids=ethereum&vs_currencies=usd" MARKET_PATH="/markets?limit=1&active=true&closed=false"
configure() { # NAME BUY-WORD MAX-STEPS -> NAME.aid.json, NAME.toml
  jq --arg name "committed-$1-e2e" --arg notary "$NOTARY_PUB" --arg with "$COMMIT_WITH" --argjson window "$WINDOW" \
    --argjson steps "$3" --arg word "$2" --arg pool "$POOL" --arg math "$MATH" --arg dex "$DEX" \
    --arg site "localhost:$DATA_PORT" --arg price "$PRICE_PATH" --arg market "$MARKET_PATH" '
      def tool(n): .tools[] | select(.name == n);
      def urls: "https://" + $site + (if startswith("https://api.coingecko") then $price else $market end);
      .name = $name
      | .agent.server = "localhost"
      | .agent.models[0] += {model: "demo-claude-guard", max_tokens: 1024}
      | .agent.systemPrompt |= gsub("(?<url>https://[^ `]+)"; .url | urls)
      | tool("wallet").call.target = $pool
      | tool("pct_change").call.target = $math
      | tool("read_page").limits += {sites: [$site], pageBytes: 4096}
      | tool("decide").definition.input_schema.properties.action.enum = [$word, "hold"]
      | tool("decide").choices |= {($word): (.buy | .target = $dex), hold: null}
      | .run.maxSteps = $steps
      | (.agent.proof, tool("read_page").proof) |= (.notaries = [$notary] | .commit = {with: $with, withinSecs: 180})
      | .run += {firstCommitSecs: 180, deadlineSecs: $window}' "$REPO/aid/examples/trading.json" > "$1.aid.json"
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
run_file_private = $([ "$1" = good ] && echo true || echo false)
connect_lead_secs = $LEAD
TOML
}
configure good buy 8
configure void purchase 8 # the stand-in model says buy, which this AID does not know
configure short buy 4
# The note of the last run, whose hash the stub gives as the account's memory root.
mkdir -p "out/memory/${POOL,,}"
printf 'BASE=2400' > "out/memory/${POOL,,}/$(cast keccak BASE=2400).txt"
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
    [ -s "$d/step-$s.presentation.tlsn" ] || die "$d: no presentation of step $s"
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
  [ ! -e "$d/commitment-$s.json" ] || die "$d: more than $s steps"
}
report() { # the commitments of all slots
  find out/slot-* -name 'commitment-*.json' ! -name '*.try-*' | sort | xargs jq -rs --arg lead "$LEAD" '
    ["mpcSetup", "handshake", "connectToCommitment", "connectToRandom", "connectToRequest", "idle"] as $keys
    | def median: sort | (.[(length - 1) / 2 | floor] + .[length / 2 | floor]) / 2 | rint;
    def right($n): tostring | (" " * ($n - length)) + .;
    def times(f): . as $rows | $keys | map(. as $k | $rows | map(.timings[$k]) | f | right(20)) | join(" ");
    (map(.misses) | add) as $misses
    | "        slotTime step \($keys | map(right(20)) | join(" "))  misses     gas",
      (.[] | "    \(.slotTime | right(12)) \(.step | right(4)) \([.] | times(.[0])) \(.misses | right(7)) \(.gasUsed | right(7))"),
      "    \("median" | right(17)) \(times(median))",
      "    \("max" | right(17)) \(times(max))",
      "    connect_lead_secs \($lead): \(length) commitments, \($misses) misses in \(length + $misses) tries (times in ms)"'
}
phase() { # how long after the start of its slot the next block is there
  local n; n=$(cast block-number --rpc-url "$RPC")
  while [ "$(cast block-number --rpc-url "$RPC")" = "$n" ]; do sleep 0.02; done
  echo "    block of slot $(cast block latest -f timestamp --rpc-url "$RPC") seen at $(date +%s.%3N)"
}
FULL=model,fetch,model,fetch,model,compute,model

echo "=== $REPEAT slot(s) from 100: 6 notarised steps each, connect_lead_secs $LEAD"
phase
plan_hash good
for ((i = 0; i < REPEAT; i++)); do
  open_slot $((100 + i))
  run_slot $((100 + i)) good
  FIRST_DIR="${FIRST_DIR:-$SLOT_DIR}"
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
echo "=== the run files"
jq -s -e '.[0].format == "guard-run/2" and (.[0].prompt | length > 0) and .[-1] == (.[-1] + {kind: "end", word: "buy"})
  and (.[1:] | map(.kind) | unique == ["commit", "compute", "connect", "end", "random", "reply", "request", "signed", "start"])
  and (map(select(.kind == "request" or .kind == "reply")) | all(.to != null or .words != null or .status != null))' \
  "$FIRST_DIR/run.jsonl" > /dev/null || die "$FIRST_DIR/run.jsonl"
for f in out/slot-*/run.jsonl; do
  tail -1 "$f" | jq -e '.kind == "end"' > /dev/null || die "$f has no end"
  ! grep -qF "$MODEL_API_KEY" "$f" || die "$f holds the API key"
  case "$f" in out/slot-1*) continue ;; esac
  # The others run without run_file_private: no note. The AID in line 1 names its form.
  jq -s -e '(.[0] | has("prompt") | not) and (.[1:] | tostring | contains("BASE=") | not)' "$f" > /dev/null || die "$f holds the note"
done
report
echo "=== all committed-session cases passed"
