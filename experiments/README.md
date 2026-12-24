# Experiments

Reproducible, offline versions of the prover-overhead measurements behind the
VET paper's evaluation ([arXiv:2512.15892](https://arxiv.org/abs/2512.15892)).
Everything here runs without API keys or network access, and the results are
tracked in git (`results/<name>/`), unlike the old git-ignored `benchmarks/`.

## Run

```bash
cargo build --release --bins
experiments/run-mock.sh                 # results/mock-<timestamp>/
ROUNDS=1,2,4,8 REPS=10 experiments/run-mock.sh my-run
```

The script makes a throw-away CA, starts the mock `model-server` (HTTPS,
`localhost:3443`) and a standalone `notary` with a fresh secp256k1 key, then
runs `automated-benchmarks` once per MPC-TLS network setting (`latency`,
`bandwidth`) for the `direct`, `tls_single_shot` and `tls_per_message`
provers. Knobs (`ROUNDS`, `REPS`, `REQ`, `RESP`, `PROVERS`, `NOTARIES`,
`OPTS`, `MODEL`) are documented at the top of `run-mock.sh`.

Each results folder holds:

| file | |
|---|---|
| `environment.txt` | date, git commit, host, all parameters |
| `<setting>/*.jsonl` | one record per run (setup time, per-round durations and sizes) |
| `summary.md` | `overhead.py` table: setup, ms/round, total, overhead vs direct |
| `summary.txt`, `summary.csv` | `cli/scripts/analyze_benchmarks.py` (needs numpy + scipy) |

`total_duration_ms` covers MPC-TLS setup plus the rounds; it does not include
the final notarisation and presentation step.

## How this relates to the paper

The paper measures provers against real model APIs (Anthropic, Mistral,
Red Pill) and remote notaries / TEE proxies, with 500-byte requests and
1000-byte target responses per round over growing conversation lengths, and
reports overhead relative to direct API calls (the abstract's "typically under
3x" for Web Proofs). Those runs need paid keys and the original deployments,
so they are not reproduced here.

These runs use the same harness and message sizes (500 / 1000 bytes) but a
mock model with ~10 ms server time on localhost. That isolates the **cost of
proving** (MPC-TLS setup, per-round MPC work) from model latency and network
distance:

- the absolute numbers (setup ms, extra ms per round) are the part that
  carries over: add them to a real model's latency to estimate the
  paper-style relative overhead;
- the "overhead vs direct" percentages are relative to a 13 ms mock call
  and are therefore far larger than the paper's; do not compare them directly;
- single-shot setup grows with the number of rounds (capacity for the whole
  transcript is preallocated), per-message setup does not, which is the
  trade-off the paper's single-shot vs per-message comparison shows;
- `latency` vs `bandwidth` is TLSNotary's MPC network setting; on loopback the
  latency setting wins, over a WAN the balance changes (see the paper).

To approximate the paper's setup, point the same harness at a real provider
(`MODEL_PRESETS=anthropic-haiku`, keys in `.env`) and at remote notaries
(`BENCH_NOTARY_REMOTE_DOMAIN`, `PROXY_HOST`, ...; see
`cli/src/bin/automated/main.rs`), with `BENCHMARK_OUT_DIR` under `results/`.

## Results

- [`results/mock-2026-12-18`](results/mock-2026-12-18/summary.md): 4-core
  Linux VM, loopback, 3 repetitions of 1/2/4 rounds.
