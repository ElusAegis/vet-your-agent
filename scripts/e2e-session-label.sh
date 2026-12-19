#!/usr/bin/env bash
# Offline end-to-end test of GUARD session label v1 ("first started session
# counts"): a notary with --session-log, two provers for the same
# (chainId, account, slot) -> one admitted and attested, one refused; the log
# survives a restart; the agent's GUARD mode records the SessionStart.
# Also times `ai-passport prove` with and without the label.
#
#   scripts/e2e-session-label.sh [BIN_DIR]     # default: target/release
#   TIMING_RUNS=5 (default) proves per variant for the timing table
set -euo pipefail

BIN_DIR="$(cd "${1:-target/release}" && pwd)"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
MODEL_PORT="${MODEL_PORT:-3444}"
NOTARY_PORT_LOG="${NOTARY_PORT_LOG:-7048}"
NOTARY_PORT_PLAIN="${NOTARY_PORT_PLAIN:-7049}"
TIMING_RUNS="${TIMING_RUNS:-5}"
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

# Throw-away CA, localhost certificate, mock model server (as e2e-local.sh).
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

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out notary.key 2>/dev/null
start_log_notary() {
  "$BIN_DIR/notary" --listen 127.0.0.1 --port "$NOTARY_PORT_LOG" --signing-key notary.key \
    --session-log sessions.jsonl >> notary-log.log 2>&1 & NOTARY_LOG_PID=$!; PIDS+=($NOTARY_LOG_PID)
  wait_port "$NOTARY_PORT_LOG"
}
start_log_notary
"$BIN_DIR/notary" --listen 127.0.0.1 --port "$NOTARY_PORT_PLAIN" --signing-key notary.key \
  > notary-plain.log 2>&1 & PIDS+=($!)
wait_port "$MODEL_PORT"
wait_port "$NOTARY_PORT_PLAIN"
NOTARY_PUB="$(grep -o 'pubkey: 0x[0-9a-f]*' notary-log.log | head -1 | cut -d' ' -f2)"

ACCOUNT=0x00000000000000000000000000000000000000a1
# prove NAME PORT [ARGS...]: one exchange, proofs into NAME/
prove() {
  local name="$1" port="$2"; shift 2
  printf "one\nexit\n" | timeout 300 "$BIN_DIR/ai-passport" prove --model-id demo-gpt-4o-mini \
    --prover tls-single --notary-type remote_non_tls --notary-domain localhost --notary-port "$port" \
    --notary-sig-alg secp256k1eth "$@" > "$name.log" 2>&1
}
proofs_of() { ls "$WORK/proofs"/*.json 2>/dev/null | grep -v session-start || true; }

echo "=== two provers, same label 31337:$ACCOUNT:7"
rm -rf proofs
prove first "$NOTARY_PORT_LOG" --guard-session "31337:$ACCOUNT:7" \
  || { echo "first prover failed"; tail -30 first.log; tail -20 notary-log.log; exit 1; }
[ "$(proofs_of | wc -l)" = 1 ] || { echo "expected one proof"; exit 1; }
SS="proofs/session-start-31337-$ACCOUNT-7.json"
[ -f "$SS" ] || { echo "missing $SS"; ls proofs; exit 1; }
"$BIN_DIR/ai-passport" verify "$(proofs_of)" --expect-key "$NOTARY_PUB" > first.verify.log 2>&1 \
  || { echo "verify failed"; cat first.verify.log; exit 1; }
grep -q "GUARD session label (guard.session.v1): 31337:$ACCOUNT:7 startedAt $(jq -r .startedAt "$SS")" first.verify.log \
  || { echo "label not in the attestation"; cat first.verify.log; exit 1; }
mv proofs proofs-first
SS="proofs-first/session-start-31337-$ACCOUNT-7.json"
if prove second "$NOTARY_PORT_LOG" --guard-session "31337:$ACCOUNT:7"; then
  echo "second prover for the same label was admitted"; exit 1
fi
grep -q "slot already started" second.log || { echo "expected the notary's refusal text"; tail -20 second.log; exit 1; }
[ -z "$(proofs_of)" ] || { echo "a refused prover produced a proof"; exit 1; }
# A stream without the preamble is refused by a --session-log notary.
if prove nolabel "$NOTARY_PORT_LOG"; then echo "unlabelled session admitted"; exit 1; fi
echo "    first admitted + attested (startedAt $(jq .startedAt "$SS"), signer $(jq -r .notary "$SS")); second refused; unlabelled refused"

echo "=== restart: the log is reloaded"
kill "$NOTARY_LOG_PID"; wait "$NOTARY_LOG_PID" 2>/dev/null || true
start_log_notary
grep -q "session log sessions.jsonl (1 started label(s))" notary-log.log \
  || { echo "log not reloaded"; tail notary-log.log; exit 1; }
if prove third "$NOTARY_PORT_LOG" --guard-session "31337:$ACCOUNT:7"; then
  echo "label admitted again after restart"; exit 1
fi
grep -q "slot already started" third.log
[ "$(jq -s 'map(.kind) | join(",")' -r sessions.jsonl)" = "start,refused,refused" ] \
  || { echo "unexpected log"; cat sessions.jsonl; exit 1; }
echo "    still refused after restart; log: $(jq -s 'map(.kind) | join(",")' -r sessions.jsonl)"

echo "=== GUARD agent with session_label = true"
SP="$REPO/agent/guard/system-prompt.txt"
SP_SHA="0x$(sha256sum "$SP" | cut -d' ' -f1)"
DEX="0x00000000000000000000000000000000000000d1"
cat > aid.json <<JSON
{"version":"guard-aid/1.1","name":"veritrade-e2e",
 "model":{"server":"localhost","path":"/v1/messages","model":"demo-claude-guard","temperature":0,"maxTokens":1024},
 "systemPromptSha256":"$SP_SHA","tools":[],"notaryKeys":["$NOTARY_PUB"],
 "freshness":{"maxStalenessSecs":300,"maxDecisionAgeSecs":600},
 "actions":{"targets":["$DEX"],"calls":[{"target":"$DEX","selector":"0xfe029156"}]}}
JSON
write_agent_toml() {
  cat > "$1" <<TOML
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
domain = "localhost"
port = $NOTARY_PORT_LOG
signature = "secp256k1eth"
session_label = true
[tools]
enabled = ["portfolio"]
[portfolio]
source = "simulated"
state_file = "$2/portfolio.json"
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
slot = 100
block_number = 12
block_hash = "0x$(printf '%064d' 12)"
block_timestamp = $(date +%s)
out_dir = "$2"
TOML
}
write_agent_toml agent.toml guard-out
timeout 600 "$BIN_DIR/agent" --config agent.toml > guard.log 2>&1 \
  || { echo "agent failed"; tail -30 guard.log; exit 1; }
M=guard-out/slot-100/manifest.json
jq -e '.accepted and .sessionStart.slot == 100 and .sessionStart.chainId == 31337
       and .sessionStart.account == "'"$ACCOUNT"'" and (.sessionStart.signature | length) == 132' "$M" > /dev/null \
  || { echo "manifest without a valid sessionStart"; jq '{accepted, problems, sessionStart}' "$M"; exit 1; }
# A second agent (another host, fresh out dir) for the same slot is refused.
write_agent_toml agent2.toml guard-out2
if timeout 300 "$BIN_DIR/agent" --config agent2.toml > guard2.log 2>&1; then
  echo "second agent for slot 100 admitted"; exit 1
fi
grep -q "slot already started" guard2.log || { echo "expected refusal"; tail -20 guard2.log; exit 1; }
echo "    slot 100 decided with sessionStart (startedAt $(jq .sessionStart.startedAt "$M")); a second agent for slot 100 refused"

echo "=== timing: ai-passport prove, $TIMING_RUNS runs each (release, localhost)"
ms() { echo $(( $(date +%s%N) / 1000000 )); }
stats() { sort -n | awk '{a[NR]=$1; s+=$1} END {printf "median %d ms, mean %d ms, min %d ms, max %d ms", (NR%2 ? a[(NR+1)/2] : (a[NR/2]+a[NR/2+1])/2), s/NR, a[1], a[NR]}'; }
: > t-label; : > t-plain
for i in $(seq 1 "$TIMING_RUNS"); do
  rm -rf proofs; t0=$(ms)
  prove "time-plain-$i" "$NOTARY_PORT_PLAIN" || { echo "plain prove failed"; tail time-plain-$i.log; exit 1; }
  echo $(( $(ms) - t0 )) >> t-plain
  rm -rf proofs; t0=$(ms)
  prove "time-label-$i" "$NOTARY_PORT_LOG" --guard-session "31337:$ACCOUNT:$((1000 + i))" \
    || { echo "labelled prove failed"; tail time-label-$i.log; exit 1; }
  echo $(( $(ms) - t0 )) >> t-label
done
echo "    without label: $(stats < t-plain)   [$(tr '\n' ' ' < t-plain)]"
echo "    with label:    $(stats < t-label)   [$(tr '\n' ' ' < t-label)]"
echo "=== all session-label e2e cases passed"
