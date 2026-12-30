# The command line tools

Everything that `ai-passport` and the servers beside it can do. Start with the [README](../README.md).

## Ways to prove

| Prover | Description | Best For | Overhead |
|--------|-------------|----------|----------|
| `direct` | Passthrough without proving | Development/testing | None |
| `proxy` | Attestation via proxy server | Low latency, trusted proxy | ~2-19% |
| `tls-single` | Single TLS session, proof at end | Short conversations | ~16-77% |
| `tls-per-message` | Fresh TLS per message | Long conversations, per-message proofs | ~16-77% (scales with rounds) |

The paper puts the overhead of proving at typically less than 3 times a direct call.

### Model APIs

The CLI auto-detects provider-specific configurations based on the API domain:

- **Anthropic** (`api.anthropic.com`)
- **OpenAI** (via RedPill proxy at `api.red-pill.ai`)
- **Mistral** (`api.mistral.ai`)
- **Fireworks** (`api.fireworks.ai`)
- **Custom/Unknown** (OpenAI-compatible defaults)

Override detection with `--model-provider` / `MODEL_API_PROVIDER`
(`anthropic`, `openai`, `custom`, `fireworks`, `mistral`, `redpill`), e.g. to
talk Anthropic Messages to the mock server on `localhost`.

## Prove and verify

```bash
ai-passport prove --prover tls-single          # one proof for a short conversation (default)
ai-passport prove --prover tls-per-message     # one proof for each message
ai-passport prove --prover proxy --proxy-host proxy.example.com --proxy-port 8443
ai-passport prove --prover direct              # no proof, for development

ai-passport verify proofs/your_proof_file.json
ai-passport verify proofs/your_proof_file.json --expect-key 0x02...   # accept only this notary's key, ask nothing
```

Settings come from flags or from a `.env` file; [`.env.example`](../.env.example) lists the common ones, and `ai-passport prove --help` all flags.

`ai-passport beacon-args --drand-info info.json` prints a drand chain's public key and timing as GUARD's `DrandBeacon` contract takes them. The file is what
drand serves at `/<chain hash>/info`.

## Options

```bash
ai-passport prove [OPTIONS]
```

| Option | Env Variable | Default | Description |
|--------|--------------|---------|-------------|
| `--prover` | `PROVER` | `tls-single` | Prover type: `direct`, `proxy`, `tls-single`, `tls-per-message` |
| `--model-id` | - | (interactive) | Model ID to use |
| `--env-file` | `APP_ENV_FILE` | `.env` | Path to environment file |

### Notary Options (for TLS provers)

| Option | Env Variable | Default | Description |
|--------|--------------|---------|-------------|
| `--notary-type` | `NOTARY_TYPE` | `ephemeral` | Notary mode: `ephemeral` (in-process, public test key, for tests only), `remote_non_tls`, `remote` (TLS) |
| `--notary-domain` | `NOTARY_DOMAIN` | `localhost` | Notary server domain |
| `--notary-port` | `NOTARY_PORT` | `7047` | Notary server port |
| - | `TLSN_EXTRA_ROOT_CA` | - | PEM file with extra root CAs for the model API (prove, verify and notary) |
| `--notary-max-sent-bytes` | `NOTARY_MAX_SENT_BYTES` | `4096` | Max bytes to send |
| `--notary-max-recv-bytes` | `NOTARY_MAX_RECV_BYTES` | `16384` | Max bytes to receive |
| `--notary-sig-alg` | `NOTARY_SIG_ALG` | `secp256k1` | Signature: `secp256k1`, or `secp256k1eth`, which Solidity can check |
| `--notary-network-optimization` | `NOTARY_NETWORK_OPTIMIZATION` | `latency` | Optimization: `latency` or `bandwidth` |

### Proxy Options (for proxy prover)

| Option | Env Variable | Default | Description |
|--------|--------------|---------|-------------|
| `--proxy-host` | `PROXY_HOST` | `localhost` | Proxy server host |
| `--proxy-port` | `PROXY_PORT` | `8443` | Proxy server port |

## Servers

### Attestation Proxy Server

The proxy server (`proxy-server`) provides a lightweight alternative to TLS notarization. It forwards requests to backend APIs while recording a transcript, which can be attested with a signature.

```bash
proxy-server --cert cert.pem --key key.pem --signing-key signing.pem --listen 0.0.0.0:8443
```

To get an attestation, clients send a request to `/__attest` after their conversation. The proxy refuses APIs on private addresses, `localhost` included, and serves any client that can reach it, so put a firewall in front if it isn't meant for everybody.

### Notary Server

Built on TLSNotary `v0.1.0-beta.1`. Since `v0.1.0-alpha.13` TLSNotary no longer
ships a `notary-server` (and the public `notary.pse.dev` endpoints do not speak
this protocol), so this repository runs its own verifier-as-notary:

```bash
# a signing key (PKCS#8 PEM, secp256k1); its compressed public key is printed at startup
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out my-notary.key
# plain TCP on 127.0.0.1:7047, signs attestations with secp256k1 (SHA-256)
cargo run --release --bin notary -- --signing-key my-notary.key
# for provers on other machines: TLS, and Ethereum-friendly signatures (keccak256, r||s||v, ecrecover-compatible)
cargo run --release --bin notary -- --listen 0.0.0.0 --signing-key my-notary.key --sig-alg secp256k1eth \
  --tls-cert cert.pem --tls-key key.pem
```

Then `ai-passport prove --notary-type remote_non_tls` (or `remote` for TLS).
A signing key is required. `--insecure-test-key` uses TLSNotary's **public
test fixture key** (`notary/notary/notary.key`) instead; anyone can forge
attestations with it, so use it only for local tests. The in-process
`ephemeral` notary of `ai-passport prove` also uses a public test key.

| Flag | Env | Default | Description |
|------|-----|---------|-------------|
| `--max-streams` | `NOTARY_MAX_STREAMS` | `3072` | Live streams per session (512 to 4096); one more ends the session |
| `--max-sent`, `--max-recv` | `NOTARY_MAX_SENT`, `NOTARY_MAX_RECV` | `65536` | Bytes per session. At least the `[notary] max_sent_kib` and `max_recv_kib` of the agents you serve |
| `--setup-timeout-secs` | `NOTARY_SETUP_TIMEOUT_SECS` | `90` | Longest time from the connection to the end of the MPC set-up. The larger of the AID's `run.firstCommitSecs` and `commit.withinSecs` is always enough |
| `--session-timeout-secs` | `NOTARY_SESSION_TIMEOUT_SECS` | `300` | Longest session: set-up, wait for the commitment, reply and proof. An agent that is cut off here may lose its stake. An interactive `tls-single` chat is one session, so give it more |
| `--max-connections` | `NOTARY_MAX_CONNECTIONS` | `8` | Sessions at once; one more is closed |
| `--max-connections-per-ip` | `NOTARY_MAX_CONNECTIONS_PER_IP` | `4` | Sessions at once from one IPv4 address or one IPv6 /64. A GUARD agent holds up to two, so this and `--max-connections` need two for each agent, and one to spare |

**Before you raise `--max-connections`**, measure the memory of the process during one session at the largest sizes you
allow. A hostile peer can make a session hold another 256 KiB for each of `--max-streams`, 768 MiB by default. The sum of
both, times `--max-connections`, must fit in RAM, because a notary that runs out of memory ends every session.
As a guide: in GUARD's DAO demo, 3 agents at once, with two sessions each, took 5.3 GB at the peak (cloud x86, 25 December 2026).
A public notary also needs a list of who may connect (a firewall or a VPN): a few machines can take all places.

`notary --help` lists every flag.

### Mock Model Server

For testing without real API credentials. It serves `GET /v1/models`, `GET /v1/models/{model}` (a test of the key),
`POST /v1/chat/completions` (OpenAI shape) and `POST /v1/messages`
(Anthropic shape) over TLS, on `MODEL_API_PORT` (3000 by default). It also reads `.env`, so run it without the one of the README:

```bash
MODEL_SERVER_TLS_CERT=cert.pem MODEL_SERVER_TLS_KEY=key.pem cargo run --release --bin model-server
```

`MODEL_SERVER_CHUNKED=1` makes both completion routes answer with
`transfer-encoding: chunked` (at least 3 chunks), as api.anthropic.com does.

## The trading agent of the paper

The agent in `agent/` has two modes. `guard` runs for a GUARD account ([AGENT.md](AGENT.md)). `trade`, the default, is VeriTrade, the case
study of the paper: each round it reads a simulated portfolio, CoinGecko prices and Polymarket markets, asks the model for
trades, and applies them.

```bash
# proves with a notary in the same process, whose test key is public
MODEL_API_KEY=... cargo run --release --bin agent -- --api-domain api.anthropic.com --prover tls-single
# reads prices through the attestation proxy
cargo run --release --bin agent -- --tool-attestation proxy --proxy-host localhost
```

Settings are in `agent.toml` ([example](../agent/agent.example.toml), which is for `guard`: set `mode = "trade"`). The API key is read only from `MODEL_API_KEY`. With the
proxy, each fetch leaves an attestation under `proofs/`.

## Benchmarks

[`experiments/`](../experiments/README.md) reproduces the prover-overhead
measurements offline (mock model server, local notary, no API keys) and keeps
the results in git:

```bash
cargo build --release --bins
experiments/run-mock.sh my-run     # -> experiments/results/my-run/
```

The paper's runs against real providers use the same harness
(`automated-benchmarks`, configured by environment variables; see
`cli/src/bin/automated/main.rs`) and `cli/scripts/analyze_benchmarks.py`.
