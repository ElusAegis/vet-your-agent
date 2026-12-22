#!/usr/bin/env bash
# Local end-to-end test of GUARD session label v1.2 ("first started session
# counts", drand + notary nonce in the TLS client random): a local drand
# beacon (drand-local, quicknet scheme, test key), anvil with a stand-in
# GuardAccount (sessionPolicy/paused/nextSlot from storage), a notary with
# --session-log/--session-rpc/--session-feed/--drand-url/--drand-chain, two
# provers for the same (chainId, account, slot) -> one admitted and attested,
# one refused; a stranger (not the sessionHost) and a lookahead slot are
# refused without touching the log; the feed serves the start; the log
# survives a restart; the agent's GUARD mode records the SessionStart.
# The notary runs behind TLS (throw-away CA, trusted via TLSN_EXTRA_ROOT_CA):
# a --session-log notary refuses plaintext, and so do the prover and agent.
# v1.2: the start (log, feed, prover's file) carries the drand round, nonce
# and client random; the presentation's server identity proof carries that
# client random and a guard.session.v2 extension re-derives it; the agent's
# manifest records drandRound/clientRandom/finishedAt/roundTime; the feed
# returns the newest starts by default. The in-process MPC test (wrong client
# random refused by the notary) runs too (E2E_MPC_TEST=0 skips it).
# Also times `ai-passport prove` with and without the label (both over TLS).
#
#   scripts/e2e-session-label.sh [BIN_DIR]     # default: target/release
#   TIMING_RUNS=5 (default) proves per variant for the timing table
#   needs Foundry (anvil, cast) in PATH or ~/.foundry/bin
set -euo pipefail

BIN_DIR="$(cd "${1:-target/release}" && pwd)"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
MODEL_PORT="${MODEL_PORT:-3444}"
NOTARY_PORT_LOG="${NOTARY_PORT_LOG:-7048}"
NOTARY_PORT_PLAIN="${NOTARY_PORT_PLAIN:-7049}"
FEED_PORT="${FEED_PORT:-7050}"
ANVIL_PORT="${ANVIL_PORT:-8546}"
DRAND_PORT="${DRAND_PORT:-8081}"
export PATH="$PATH:$HOME/.foundry/bin"
command -v anvil > /dev/null && command -v cast > /dev/null || { echo "needs Foundry (anvil, cast)"; exit 1; }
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

# drand: a local beacon with drand's quicknet scheme and a TEST key (the real
# quicknet, api.drand.sh, is not reachable here). The notary and the agent pin
# its chain info.
"$BIN_DIR/drand-local" --listen "127.0.0.1:$DRAND_PORT" --period 3 --write-info drand-info.json \
  > drand.log 2>&1 & PIDS+=($!)
wait_port "$DRAND_PORT"
DRAND="http://127.0.0.1:$DRAND_PORT"
jq -e '.schemeID == "bls-unchained-g1-rfc9380" and (.public_key | length) == 192' drand-info.json > /dev/null \
  || { echo "bad drand chain info"; cat drand-info.json; exit 1; }

# Chain: anvil, and at ACCOUNT a stand-in GuardAccount whose storage slots
# 0..6 are sessionNotary, sessionHost, abortGrace, abortPenalty,
# reporterReward, nextSlot, paused (same code as notary/tests/session_log.rs).
RPC="http://127.0.0.1:$ANVIL_PORT"
anvil --port "$ANVIL_PORT" --silent > anvil.log 2>&1 & PIDS+=($!)
wait_port "$ANVIL_PORT"
ACCOUNT=0x00000000000000000000000000000000000000a1
MOCK_ACCOUNT_CODE=0x60003560e01c80639cfa8f021461002b578063448bdfd71461004f5780635c975abb1461005b57600080fd5b60005460005260015460205260025460405260035460605260045460805260a06000f35b60055460005260206000f35b60065460005260206000f3
cast rpc --rpc-url "$RPC" anvil_setCode "$ACCOUNT" "$MOCK_ACCOUNT_CODE" > /dev/null
set_word() { cast rpc --rpc-url "$RPC" anvil_setStorageAt "$ACCOUNT" "$1" "$(cast to-uint256 "$2")" > /dev/null; }
set_next_slot() { set_word 0x5 "$1"; }
# The account's sessionHost: this key signs every SessionRequest.
export GUARD_HOST_KEY=0x4848484848484848484848484848484848484848484848484848484848484848
HOST_ADDR="$(cast wallet address --private-key "$GUARD_HOST_KEY")"
set_word 0x1 "$HOST_ADDR"

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out notary.key 2>/dev/null
# Plaintext with --session-log is refused (on-path SessionRequest hijack).
if "$BIN_DIR/notary" --listen 127.0.0.1 --port "$NOTARY_PORT_LOG" --signing-key notary.key \
  --session-log refused.jsonl --session-rpc "$RPC" > notary-plaintext.log 2>&1; then
  echo "notary accepted --session-log without TLS"; exit 1
fi
grep -q -- "--session-log needs --tls-cert/--tls-key" notary-plaintext.log \
  || { echo "expected the TLS refusal"; cat notary-plaintext.log; exit 1; }
NOTARY_TLS=(--tls-cert fullchain.pem --tls-key server.key)
start_log_notary() {
  "$BIN_DIR/notary" --listen 127.0.0.1 --port "$NOTARY_PORT_LOG" --signing-key notary.key "${NOTARY_TLS[@]}" \
    --session-log sessions.jsonl --session-rpc "$RPC" --session-feed "127.0.0.1:$FEED_PORT" \
    --allow-account "31337:$ACCOUNT" \
    --drand-url "$DRAND" --drand-chain drand-info.json --allow-test-beacon \
    >> notary-log.log 2>&1 & NOTARY_LOG_PID=$!; PIDS+=($NOTARY_LOG_PID)
  wait_port "$NOTARY_PORT_LOG"
}
start_log_notary
NOTARY_ADDR="$(grep -o 'SessionStart signer 0x[0-9a-f]*' notary-log.log | head -1 | cut -d' ' -f3)"
set_word 0x0 "$NOTARY_ADDR"
set_next_slot 7
"$BIN_DIR/notary" --listen 127.0.0.1 --port "$NOTARY_PORT_PLAIN" --signing-key notary.key "${NOTARY_TLS[@]}" \
  > notary-plain.log 2>&1 & PIDS+=($!)
wait_port "$MODEL_PORT"
wait_port "$NOTARY_PORT_PLAIN"
NOTARY_PUB="$(grep -o 'pubkey: 0x[0-9a-f]*' notary-log.log | head -1 | cut -d' ' -f2)"

# prove NAME PORT [ARGS...]: one exchange over TLS to the notary, proofs into NAME/
prove() {
  local name="$1" port="$2"; shift 2
  printf "one\nexit\n" | timeout 300 "$BIN_DIR/ai-passport" prove --model-id demo-gpt-4o-mini \
    --prover tls-single --notary-type remote --notary-domain localhost --notary-port "$port" \
    --notary-sig-alg secp256k1eth "$@" > "$name.log" 2>&1
}
proofs_of() { ls "$WORK/proofs"/*.json 2>/dev/null | grep -v session-start || true; }

echo "=== the prover refuses a label over a plaintext notary connection"
if printf "one\nexit\n" | timeout 60 "$BIN_DIR/ai-passport" prove --model-id demo-gpt-4o-mini \
  --prover tls-single --notary-type remote_non_tls --notary-domain localhost --notary-port "$NOTARY_PORT_LOG" \
  --guard-session "31337:$ACCOUNT:7" > plaintext.log 2>&1; then
  echo "prover sent a label over plaintext"; exit 1
fi
grep -q "needs TLS to the notary" plaintext.log || { echo "expected the prover's TLS refusal"; tail plaintext.log; exit 1; }
echo "    notary: --session-log without TLS refused; prover: --guard-session over remote_non_tls refused"

echo "=== two provers, same label 31337:$ACCOUNT:7"
rm -rf proofs
prove first "$NOTARY_PORT_LOG" --guard-session "31337:$ACCOUNT:7" --guard-drand-chain drand-info.json --guard-allow-test-beacon \
  || { echo "first prover failed"; tail -30 first.log; tail -20 notary-log.log; exit 1; }
[ "$(proofs_of | wc -l)" = 1 ] || { echo "expected one proof"; exit 1; }
SS="proofs/session-start-31337-$ACCOUNT-7.json"
[ -f "$SS" ] || { echo "missing $SS"; ls proofs; exit 1; }
"$BIN_DIR/ai-passport" verify "$(proofs_of)" --expect-key "$NOTARY_PUB" > first.verify.log 2>&1 \
  || { echo "verify failed"; cat first.verify.log; exit 1; }
# v1.2: the start carries drandRound/nonce/clientRandom; the presentation's
# TLS handshake used exactly that client random (verify checks it against
# the server identity proof and the guard.session.v2 extension).
jq -e '(.drandRound > 0) and (.clientRandom | length) == 66 and (.nonce | length) == 66
       and (.drandSignature | length) == 98' "$SS" > /dev/null || { echo "start without v1.2 entropy"; cat "$SS"; exit 1; }
CR="$(jq -r .clientRandom "$SS")"; ROUND="$(jq -r .drandRound "$SS")"
grep -q "GUARD session label (guard.session.v2): 31337:$ACCOUNT:7 host $(echo "$HOST_ADDR" | tr A-F a-f) startedAt $(jq -r .startedAt "$SS") finishedAt [0-9]* drandRound $ROUND clientRandom $CR (matches the TLS handshake)" first.verify.log \
  || { echo "label/client random not in the attestation"; cat first.verify.log; exit 1; }
grep -q "\"clientRandom\":\"$CR\"" sessions.jsonl || { echo "client random not in the notary's log"; cat sessions.jsonl; exit 1; }
# The drand round really is the local beacon's (BLS signature), round time <= startedAt.
[ "$(curl -sf --noproxy '*' "$DRAND/public/$ROUND" | jq -r .signature)" = "$(jq -r .drandSignature "$SS" | cut -c3-)" ] \
  || { echo "drand signature differs from the beacon's round $ROUND"; exit 1; }
ROUND_TIME=$(( $(jq .genesis_time drand-info.json) + (ROUND - 1) * $(jq .period drand-info.json) ))
[ "$ROUND_TIME" -le "$(jq .startedAt "$SS")" ] || { echo "drand round after startedAt"; exit 1; }
mv proofs proofs-first
SS="proofs-first/session-start-31337-$ACCOUNT-7.json"
if prove second "$NOTARY_PORT_LOG" --guard-session "31337:$ACCOUNT:7"; then
  echo "second prover for the same label was admitted"; exit 1
fi
grep -q "slot already started" second.log || { echo "expected the notary's refusal text"; tail -20 second.log; exit 1; }
[ -z "$(proofs_of)" ] || { echo "a refused prover produced a proof"; exit 1; }
# A stream without the preamble is refused by a --session-log notary.
if prove nolabel "$NOTARY_PORT_LOG"; then echo "unlabelled session admitted"; exit 1; fi
# Not the account's sessionHost, and a slot ahead of nextSlot: refused, nothing logged.
set_next_slot 8
if GUARD_HOST_KEY=0x2222222222222222222222222222222222222222222222222222222222222222 \
  prove stranger "$NOTARY_PORT_LOG" --guard-session "31337:$ACCOUNT:8"; then
  echo "a stranger's session was admitted"; exit 1
fi
grep -q "is not the account's sessionHost" stranger.log || { echo "expected the host refusal"; tail -20 stranger.log; exit 1; }
if prove lookahead "$NOTARY_PORT_LOG" --guard-session "31337:$ACCOUNT:9"; then
  echo "a lookahead slot was admitted"; exit 1
fi
grep -q "is not the account's nextSlot 8" lookahead.log || { echo "expected the nextSlot refusal"; tail -20 lookahead.log; exit 1; }
[ "$(wc -l < sessions.jsonl)" = 1 ] || { echo "refusals touched the log"; cat sessions.jsonl; exit 1; }
# The public feed serves the start (what a watcher needs for reportAbort).
FEED="http://127.0.0.1:$FEED_PORT"
[ "$(curl -sf --noproxy '*' "$FEED/sessions/31337/$ACCOUNT/7" | jq -r .signature)" = "$(jq -r .signature "$SS")" ] \
  || { echo "feed does not serve the start"; exit 1; }
[ "$(curl -sf --noproxy '*' "$FEED/sessions/31337/$ACCOUNT/7" | jq -r .clientRandom)" = "$CR" ] \
  || { echo "feed does not serve the client random"; exit 1; }
[ "$(curl -sf --noproxy '*' "$FEED/sessions?chainId=31337&account=$ACCOUNT" | jq length)" = 1 ] || { echo "feed list"; exit 1; }
[ "$(curl -s -o /dev/null -w '%{http_code}' --noproxy '*' "$FEED/sessions/31337/$ACCOUNT/8")" = 404 ] || { echo "feed 404"; exit 1; }
echo "    first admitted + attested (startedAt $(jq .startedAt "$SS"), signer $(jq -r .notary "$SS"), host $(jq -r .host "$SS"));"
echo "    drand round $ROUND (round time $ROUND_TIME), clientRandom $CR in log, feed, start and the TLS handshake;"
echo "    second refused; unlabelled refused; stranger host refused; lookahead slot refused; log untouched; feed: $(curl -sf --noproxy '*' "$FEED/stats")"

echo "=== restart: the log is reloaded"
kill "$NOTARY_LOG_PID"; wait "$NOTARY_LOG_PID" 2>/dev/null || true
start_log_notary
grep -q "session log sessions.jsonl (1 started label(s)), chain 31337" notary-log.log \
  || { echo "log not reloaded"; tail notary-log.log; exit 1; }
set_next_slot 7
if prove third "$NOTARY_PORT_LOG" --guard-session "31337:$ACCOUNT:7"; then
  echo "label admitted again after restart"; exit 1
fi
grep -q "slot already started" third.log
[ "$(jq -s 'map(.kind) | join(",")' -r sessions.jsonl)" = "start" ] \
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
mode = "remote"
domain = "localhost"
port = $NOTARY_PORT_LOG
signature = "secp256k1eth"
session_label = true
session_feed = "http://127.0.0.1:$FEED_PORT"
drand_chain = "drand-info.json"
# drand-local signs with the public test key (refused otherwise).
allow_test_beacon = true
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
set_next_slot 100
timeout 600 "$BIN_DIR/agent" --config agent.toml > guard.log 2>&1 \
  || { echo "agent failed"; tail -30 guard.log; exit 1; }
M=guard-out/slot-100/manifest.json
jq -e '.accepted and .sessionStart.slot == 100 and .sessionStart.chainId == 31337
       and .sessionStart.account == "'"$ACCOUNT"'" and (.sessionStart.signature | length) == 132
       and (.sessionStart.host | ascii_downcase) == ("'"$HOST_ADDR"'" | ascii_downcase)
       and .sessionStart.drandRound > 0 and (.sessionStart.clientRandom | length) == 66
       and (.sessionStart.nonce | length) == 66 and .sessionStart.roundTime <= .sessionStart.startedAt
       and .sessionStart.startedAt <= .sessionStart.finishedAt
       and .sessionStart.drandChain == "'"$(jq -r .hash drand-info.json)"'"' "$M" > /dev/null \
  || { echo "manifest without a valid sessionStart"; jq '{accepted, problems, sessionStart}' "$M"; exit 1; }
# A second agent (another host, fresh out dir) for the same slot is refused.
write_agent_toml agent2.toml guard-out2
if timeout 300 "$BIN_DIR/agent" --config agent2.toml > guard2.log 2>&1; then
  echo "second agent for slot 100 admitted"; exit 1
fi
grep -q "slot already started" guard2.log || { echo "expected refusal"; tail -20 guard2.log; exit 1; }
echo "    slot 100 decided with sessionStart (startedAt $(jq .sessionStart.startedAt "$M"), drandRound $(jq .sessionStart.drandRound "$M"), finishedAt $(jq .sessionStart.finishedAt "$M")); a second agent for slot 100 refused"

echo "=== timing: ai-passport prove, $TIMING_RUNS runs each (release, localhost, TLS to the notary)"
ms() { echo $(( $(date +%s%N) / 1000000 )); }
stats() { sort -n | awk '{a[NR]=$1; s+=$1} END {printf "median %d ms, mean %d ms, min %d ms, max %d ms", (NR%2 ? a[(NR+1)/2] : (a[NR/2]+a[NR/2+1])/2), s/NR, a[1], a[NR]}'; }
: > t-label; : > t-plain
for i in $(seq 1 "$TIMING_RUNS"); do
  rm -rf proofs; t0=$(ms)
  prove "time-plain-$i" "$NOTARY_PORT_PLAIN" || { echo "plain prove failed"; tail time-plain-$i.log; exit 1; }
  echo $(( $(ms) - t0 )) >> t-plain
  set_next_slot $((1000 + i))
  rm -rf proofs; t0=$(ms)
  prove "time-label-$i" "$NOTARY_PORT_LOG" --guard-session "31337:$ACCOUNT:$((1000 + i))" --guard-drand-chain drand-info.json --guard-allow-test-beacon \
    || { echo "labelled prove failed"; tail time-label-$i.log; exit 1; }
  echo $(( $(ms) - t0 )) >> t-label
done
echo "    without label: $(stats < t-plain)   [$(tr '\n' ' ' < t-plain)]"
echo "    with label:    $(stats < t-label)   [$(tr '\n' ' ' < t-label)]"
# The feed without fromSlot returns the NEWEST starts (round-3 L-2).
NEWEST="$(curl -sf --noproxy '*' "$FEED/sessions?chainId=31337&account=$ACCOUNT&limit=2" | jq -c 'map(.slot)')"
[ "$NEWEST" = "[$((1000 + TIMING_RUNS - 1)),$((1000 + TIMING_RUNS))]" ] || { echo "feed default is not the newest: $NEWEST"; exit 1; }
echo "    feed ?limit=2 (no fromSlot): slots $NEWEST (newest)"
if [ "${E2E_MPC_TEST:-1}" = 1 ]; then
  echo "=== MPC-TLS with a wrong / the notary's client random (cargo test --release, in process)"
  (cd "$REPO" && cargo test --release --locked -q -p ai-passport --test client_random_mpc -- --nocapture 2>&1) > mpc-test.log \
    || { echo "client_random_mpc failed"; tail -30 mpc-test.log; exit 1; }
  grep -oE "(notary: .*client random mismatch.*|presentation: .*)" mpc-test.log | sed "s/^/    /" | cut -c1-200
fi
echo "=== all session-label e2e cases passed"
