#!/usr/bin/env bash
# Reproducible prover-overhead benchmarks against the mock model server.
# No API keys, no network: throw-away CA, local `model-server`, local `notary`
# with a fresh key. Results go to experiments/results/<NAME>/ (tracked).
#
#   experiments/run-mock.sh [NAME]
#
# Environment (defaults in brackets):
#   BIN_DIR   [target/release]       binaries (cargo build --release --bins)
#   ROUNDS    [1,2,4]                conversation lengths (BENCHMARK_MAX_ROUNDS)
#   REPS      [3]                    repetitions of the whole suite
#   REQ       [500]  RESP [1000]     target request / response bytes per round
#   PROVERS   [direct,tls_single_shot,tls_per_message]
#   NOTARIES  [notary-local]         notary-local (standalone, TCP) | notary-ephemeral
#   OPTS      [latency,bandwidth]    MPC-TLS network optimisation settings
#   MODEL     [custom-instant]       mock model id preset (~10 ms server time)
# Trace logs land in <NAME>/<opt>/logs/ (git-ignored).
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
BIN_DIR="$(cd "${BIN_DIR:-$REPO/target/release}" && pwd)"
NAME="${1:-mock-$(date -u +%Y%m%d-%H%M%S)}"
OUT="$REPO/experiments/results/$NAME"
ROUNDS="${ROUNDS:-1,2,4}" REPS="${REPS:-3}" REQ="${REQ:-500}" RESP="${RESP:-1000}"
PROVERS="${PROVERS:-direct,tls_single_shot,tls_per_message}"
NOTARIES="${NOTARIES:-notary-local}" OPTS="${OPTS:-latency,bandwidth}"
MODEL="${MODEL:-custom-instant}"
MODEL_PORT="${MODEL_PORT:-3443}" NOTARY_PORT="${NOTARY_PORT:-7047}"

if [ -e "$OUT" ]; then echo "$OUT exists; pick another NAME" >&2; exit 1; fi
for b in model-server notary automated-benchmarks; do
  [ -x "$BIN_DIR/$b" ] || { echo "missing $BIN_DIR/$b (cargo build --release --bins)" >&2; exit 1; }
done

WORK="$(mktemp -d)"
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  rm -r "${WORK:?}"
}
trap cleanup EXIT

wait_port() {
  for _ in $(seq 1 60); do
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
    sleep 0.5
  done
  echo "port $1 never opened" >&2; return 1
}

cd "$WORK"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout ca.key -out ca.pem -days 2 -subj "/CN=VET bench CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout server.key -out server.csr -subj "/CN=localhost" 2>/dev/null
printf "subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n" > ext.cnf
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -out server.pem -days 2 -extfile ext.cnf 2>/dev/null
cat server.pem ca.pem > fullchain.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out notary.key 2>/dev/null

export TLSN_EXTRA_ROOT_CA="$WORK/ca.pem"
export NO_PROXY="localhost,127.0.0.1${NO_PROXY:+,$NO_PROXY}" no_proxy="localhost,127.0.0.1"

MODEL_SERVER_TLS_CERT=fullchain.pem MODEL_SERVER_TLS_KEY=server.key MODEL_API_PORT="$MODEL_PORT" \
  MODEL_API_KEY=bench RUST_LOG=warn "$BIN_DIR/model-server" > model-server.log 2>&1 & PIDS+=($!)
"$BIN_DIR/notary" --listen 127.0.0.1 --port "$NOTARY_PORT" --signing-key notary.key \
  > notary.log 2>&1 & PIDS+=($!)
wait_port "$MODEL_PORT"; wait_port "$NOTARY_PORT"

mkdir -p "$OUT"
{
  echo "name: $NAME"
  echo "date_utc: $(date -u +%FT%TZ)"
  echo "git: $(git -C "$REPO" rev-parse HEAD)$(git -C "$REPO" diff --quiet || echo ' (dirty)')"
  echo "host: $(uname -srm), $(nproc) cpus"
  echo "model: $MODEL (mock model-server on localhost:$MODEL_PORT)"
  echo "provers: $PROVERS"
  echo "notaries: $NOTARIES (standalone notary on 127.0.0.1:$NOTARY_PORT)"
  echo "rounds: $ROUNDS  repetitions: $REPS  request_bytes: $REQ  response_bytes: $RESP"
  echo "network_optimisation: $OPTS"
} > "$OUT/environment.txt"

IFS=',' read -ra opt_list <<< "$OPTS"
for opt in "${opt_list[@]}"; do
  echo "=== $opt"
  BENCHMARK_OUT_DIR="$OUT/$opt" \
  NOTARY_NETWORK_OPTIMIZATION_OVERWRITE="$opt" \
  MODEL_PRESETS="$MODEL" CUSTOM_API_DOMAIN=localhost CUSTOM_API_PORT="$MODEL_PORT" CUSTOM_API_KEY=bench \
  PROVER_PRESETS="$PROVERS" NOTARY_PRESETS="$NOTARIES" \
  BENCHMARK_MAX_ROUNDS="$ROUNDS" BENCHMARK_REPETITIONS="$REPS" \
  BENCHMARK_REQUEST_BYTES="$REQ" BENCHMARK_RESPONSE_BYTES="$RESP" \
  RUST_LOG="${RUST_LOG:-warn}" \
    "$BIN_DIR/automated-benchmarks"
done

python3 "$REPO/experiments/overhead.py" "$OUT" > "$OUT/summary.md"
echo "overhead table: $OUT/summary.md"
if python3 -c "import numpy, scipy" 2>/dev/null; then
  python3 "$REPO/cli/scripts/analyze_benchmarks.py" --format report "$OUT"/*/*.jsonl > "$OUT/summary.txt"
  python3 "$REPO/cli/scripts/analyze_benchmarks.py" --format csv "$OUT"/*/*.jsonl > "$OUT/summary.csv"
  echo "summary: $OUT/summary.txt"
else
  echo "numpy/scipy missing: pip install -r cli/scripts/requirements.txt, then"
  echo "  python3 cli/scripts/analyze_benchmarks.py --format report $OUT/*/*.jsonl"
fi
echo "results: $OUT"
