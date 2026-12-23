#!/usr/bin/env bash
# Local end-to-end run of commit-first sessions (guard docs/SESSIONS.md, docs/guard-trading.md "Committed sessions")
# against an UNMODIFIED TLSNotary notary (stock-notary/):
#
#   a JSON-RPC stub (stand-in account, provider pool, slot clock, verifier config, one compute tool), two guard-signers
#   (threshold 2), stock-notary, the stand-in model server and guard-price-stub over HTTPS (throw-away CA).
#
#   slot 100: model -> fetch -> model -> fetch -> model -> compute (local) -> model -> guard block + memory
#   slot 101: the same loop, but the model's guard block is no valid decision: the slot ends "void", exit code 0
#   then:     slot 101 again is refused; with no duty in the pool nothing is opened
#
#   scripts/e2e-committed.sh [BIN_DIR]      # default: target/release
#   STOCK_NOTARY_BIN: default stock-notary/target/release/stock-notary (cd stock-notary && cargo build --release)
#   KEEP_E2E=1 keeps the work directory; needs python3, jq, openssl, curl
set -euo pipefail

BIN_DIR="$(cd "${1:-target/release}" && pwd)"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
STOCK_NOTARY_BIN="${STOCK_NOTARY_BIN:-$REPO/stock-notary/target/release/stock-notary}"
WORK="$(mktemp -d)"
MODEL_PORT="${MODEL_PORT:-3455}"
DATA_PORT="${DATA_PORT:-7444}"
NOTARY_PORT="${NOTARY_PORT:-7060}"
SIGNER_PORT="${SIGNER_PORT:-7061}" # and the next one
RPC_PORT="${RPC_PORT:-8548}"
for t in python3 jq openssl curl; do command -v "$t" > /dev/null || { echo "needs $t"; exit 1; }; done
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

echo "=== setup: CA, model server, data stub (HTTPS), chain stub, stock notary, two signers"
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

ACCOUNT=0x00000000000000000000000000000000000000a1
POOL=0x00000000000000000000000000000000000000a2 # also the slot clock
VERIFIER=0x00000000000000000000000000000000000000a3
MATH=0x00000000000000000000000000000000000000a4
DEX=0x00000000000000000000000000000000000000d1
export GUARD_HOST_KEY=0x4848484848484848484848484848484848484848484848484848484848484848
OPERATOR=1999bec693cfc3ffa9727070f9e2b8091ec563bf # its address
WINDOW=600
# chain.json: {slot, block, time, owed, planHash}. Selectors: cast sig.
cat > chain.py <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

port, operator, verifier, window = int(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])
word = lambda v: (v if isinstance(v, str) else format(v, "x")).rjust(64, "0")
block_hash = lambda n: "0x" + word(format(0xB10C0000 + n, "x"))


def call(data, c):
    sel, args = data[2:10], data[10:]
    due = [1, c["slot"], c["block"], c["time"], c["time"] + window] if c["owed"] else [0] * 5
    words = {
        "448bdfd7": [c["slot"]],  # nextSlot()
        "79502c55": [0, 0, 0, verifier[2:]] + [0] * 8,  # config()
        "0e68ec95": ["dead", c["planHash"][2:], 300, 1024, 0, 0, 0],  # TraceVerifier.config(address)
        "f007a360": [0],  # memoryRoot(address)
        "b228c8c1": [c["slot"], c["block"], c["time"]],  # clock(address)
        "44c2a66e": due,  # dutyOf(address)
        "636f35d3": [operator],  # operatorOf(address)
        "2e405215": [0],  # pctChange(int256,int256): the mock model passes the same price twice
    }.get(sel)
    return None if words is None else "0x" + "".join(map(word, words))


class Rpc(BaseHTTPRequestHandler):
    def do_POST(self):
        q = json.loads(self.rfile.read(int(self.headers["content-length"])))
        c, m, p = json.load(open("chain.json")), q["method"], q["params"]
        out = {"jsonrpc": "2.0", "id": q["id"]}
        if m == "eth_call":
            r = call(p[0].get("data") or p[0]["input"], c)
        elif m == "eth_getBlockByNumber":
            n = c["block"] if p[0] == "latest" else int(p[0], 16)
            r = {"number": hex(n), "hash": block_hash(n), "timestamp": hex(c["time"])}
        else:
            r = {"eth_chainId": "0x7a69", "eth_blockNumber": hex(c["block"]), "eth_getCode": "0x", "eth_getLogs": []}.get(m)
        out.update({"error": {"code": 3, "message": "execution reverted"}} if r is None else {"result": r})
        body = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


ThreadingHTTPServer(("127.0.0.1", port), Rpc).serve_forever()
PY
PLAN=0x00
set_chain() { # SLOT OWED: the pool opened SLOT now
  jq -n --argjson slot "$1" --argjson owed "$2" --argjson time "$(date +%s)" --arg plan "$PLAN" \
    '{slot: $slot, block: (4000 + $slot), time: $time, owed: $owed, planHash: $plan}' > chain.new
  mv chain.new chain.json
}
set_chain 100 true
RPC="http://127.0.0.1:$RPC_PORT"
python3 chain.py "$RPC_PORT" "$OPERATOR" "$VERIFIER" "$WINDOW" > chain.log 2>&1 & PIDS+=($!)
wait_port "$RPC_PORT"

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out notary.key 2>/dev/null
NOTARY_PUB="0x$(openssl ec -in notary.key -pubout -conv_form compressed -outform DER 2>/dev/null | tail -c 33 | od -An -v -tx1 | tr -d ' \n')"
"$STOCK_NOTARY_BIN" --listen "127.0.0.1:$NOTARY_PORT" --signing-key notary.key > notary.log 2>&1 & PIDS+=($!)
for i in 0 1; do
  GUARD_SIGNER_KEY="0x$(openssl rand -hex 32)" "$BIN_DIR/guard-signer" --listen "127.0.0.1:$((SIGNER_PORT + i))" \
    --log "signer-$i.jsonl" --rpc "$RPC" --chain-id 31337 --pool "$POOL" > "signer-$i.log" 2>&1 & PIDS+=($!)
done
for p in "$MODEL_PORT" "$DATA_PORT" "$NOTARY_PORT" "$SIGNER_PORT" "$((SIGNER_PORT + 1))"; do wait_port "$p"; done

configure() { # NAME CANDIDATE-JSON -> NAME.txt, NAME.aid.json, NAME.toml
  sed -e "s/@MAX_STEPS@/8/; s/@MAX_FETCHES@/3/; s/@DATA_HOST@/localhost:$DATA_PORT/; s/@MEMORY_BYTES@/1024/" \
    -e "s|^CANDIDATE buy .*|CANDIDATE buy $2|; s/@BUY_USDC@/25/" -e '/^GUARD-TOOL sma /d' \
    "$REPO/agent/guard/system-prompt.zk.txt" > "$1.txt"
  cat > "$1.aid.json" <<JSON
{"version":"guard-aid/1.1","name":"committed-$1-e2e",
 "model":{"server":"localhost","path":"/v1/messages","model":"demo-claude-guard","temperature":0,"maxTokens":1024,"authHeaderValueLength":10},
 "systemPromptSha256":"0x$(sha256sum "$1.txt" | cut -d' ' -f1)",
 "tools":[{"name":"pct_change","kind":"compute","target":"$MATH","signature":"pctChange(int256,int256)","selector":"0x2e405215"}],
 "notaryKeys":["$NOTARY_PUB"],
 "freshness":{"maxStalenessSecs":120,"maxDecisionAgeSecs":$WINDOW},
 "actions":{"targets":["$DEX"],"calls":[{"target":"$DEX","selector":"0xfe029156"}]},
 "trace":{"version":"guard.trace.v1","memory":{"maxBytes":1024},"hostText":"none",
   "context":{"step":"clock","blockWord":1,"timeWord":2},"steps":[
   {"name":"clock","kind":"chain.read","target":"$POOL","data":"0xb228c8c1<account>","toleranceBps":0,
    "words":[{"index":0,"format":"uint"},{"index":1,"format":"uint"},{"index":2,"format":"uint"}]}]},
 "fetch":{"allow":["localhost:$DATA_PORT"],"maxFetchesPerSlot":3,"maxSteps":8,"maxResponseBytes":4096,"extract":["json","text"],"disclose":"full"}}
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
signers = ["http://127.0.0.1:$SIGNER_PORT", "http://127.0.0.1:$((SIGNER_PORT + 1))"]
threshold = 2
pool = "$POOL"
TOML
}
W() { printf '%064x' "$1"; }
SWAP="0xfe029156$(W 0xc1)$(W 0xe1)$(W 25000000)$(W 1)" # swap(USDC, WETH, 25 USDC, minOut 1)
configure good "{\"intent\":{\"data\":\"$SWAP\",\"gasLimit\":200000,\"target\":\"$DEX\",\"value\":\"0\"}}"
configure void '{"intent":{"target":"the exchange"}}'
"$BIN_DIR/agent" --config good.toml --print-plan 2> print-plan.err | sed -n '/^{/,$p' > plan.json || { cat print-plan.err; die "print-plan"; }
PLAN=$(jq -r .planHash plan.json)

run_slot() { # SLOT CONFIG
  local t0 r=0; t0=$(date +%s%N)
  RUST_LOG=info timeout 600 "$BIN_DIR/agent" --config "$2.toml" --slot "$1" > "agent-$1.log" 2>&1 || r=$?
  [ "$r" = 0 ] || { tail -40 "agent-$1.log"; tail -5 notary.log signer-0.log; die "agent slot $1: exit $r"; }
  echo "    agent run: $(( ($(date +%s%N) - t0) / 1000000 )) ms"
  grep -oE "(TLS handshake with the server|first request byte).*" "agent-$1.log" | sed 's/^/      /'
}
check_slot() { # SLOT VOID: bundle, manifest, presentations and commitments of notary steps 0..4
  local d="out/slot-$1-block-$((4000 + $1))" s
  jq -e --argjson v "$2" '.void == $v and (.loop | length) == 7' "$d/trace-bundle.json" > /dev/null || die "slot $1 bundle"
  jq -e --argjson v "$2" '.void == $v and .accepted and (.envelope == null) == $v' "$d/manifest.json" > /dev/null \
    || { jq '.accepted, .problems, .envelope' "$d/manifest.json"; die "slot $1 manifest"; }
  [ "$(jq -r '[.loop[].kind] | join(",")' "$d/trace-bundle.json")" = model,fetch,model,fetch,model,compute,model ] || die "loop"
  for s in 0 1 2 3 4 5; do
    [ -s "$d/step-$s.presentation.tlsn" ] || die "slot $1: no presentation of step $s"
    jq -e --argjson s "$s" --argjson slot "$1" '.step == $s and .slot == $slot and (.signatures | length) == 262' \
      "$d/commitment-$s.json" > /dev/null || die "slot $1: commitment of step $s"
  done
}

echo "=== slot 100: 6 notarised steps, each committed first"
set_chain 100 true
run_slot 100 good
check_slot 100 false

echo "=== slot 101: the final reply is no valid decision: void"
set_chain 101 true
run_slot 101 void
check_slot 101 true

echo "=== refused: slot 101 again; a slot without a duty"
if timeout 60 "$BIN_DIR/agent" --config void.toml --slot 101 --force > again.log 2>&1; then die "slot 101 ran twice"; fi
grep -q "cannot run again" again.log || { tail again.log; die "expected the refusal of --force"; }
issued=$(grep -c "attestation issued" notary.log)
set_chain 102 false
if timeout 60 "$BIN_DIR/agent" --config good.toml --slot 102 > none.log 2>&1; then die "a slot ran without a duty"; fi
grep -q "owes no answer" none.log || { tail none.log; die "expected: no duty"; }
[ "$(grep -c "attestation issued" notary.log)" = "$issued" ] || die "a session was opened without a duty"
for i in 0 1; do
  curl -sf "http://127.0.0.1:$((SIGNER_PORT + i))/commitments" > "c$i.json"
  [ "$(jq length "c$i.json")" = "$(wc -l < "signer-$i.jsonl")" ] || die "signer $i: /commitments and its log differ"
done
echo "    $issued attestations by the stock notary, $(jq length c0.json) commitments per signer"
echo "=== all committed-session cases passed"
