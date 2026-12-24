# AI Passport - Proofs of Autonomy

## Introduction

**AI Passport** is a framework for generating and verifying **cryptographic proofs of AI agent outputs**.
It provides a way to authenticate that a given conversation or tool call was genuinely produced by a specific model,
without having to trust the host running the agent.

The framework builds on the academic foundations introduced
in [VET Your Agent: Towards Host-Independent Autonomy via Verifiable Execution Traces](https://arxiv.org/abs/2512.15892)
and [Agent Proofs (ICML '25 workshop)](https://openreview.net/forum?id=3vC8POdixP).

Key properties:

- **Host-independent authentication**: proofs bind outputs to an *Agent Identity Document (AID)* rather than to a host.
- **Verifiable conversations**: any user can later verify that model responses came from the stated service and model ID.
- **Multiple proof strategies**: choose between TLS notarization, proxy attestation, or TEE-based proving depending on your trust model and performance requirements.

---

## Architecture

AI Passport supports multiple **prover types** for different use cases:

| Prover | Description | Best For | Overhead |
|--------|-------------|----------|----------|
| `direct` | Passthrough without proving | Development/testing | None |
| `proxy` | Attestation via proxy server | Low latency, trusted proxy | ~2-19% |
| `tls-single` | Single TLS session, proof at end | Short conversations | ~16-77% |
| `tls-per-message` | Fresh TLS per message | Long conversations, per-message proofs | ~16-77% (scales with rounds) |

### Supported API Providers

The CLI auto-detects provider-specific configurations based on the API domain:

- **Anthropic** (`api.anthropic.com`)
- **OpenAI** (via RedPill proxy at `api.red-pill.ai`)
- **Mistral** (`api.mistral.ai`)
- **Fireworks** (`api.fireworks.ai`)
- **Custom/Unknown** (OpenAI-compatible defaults)

Override detection with `--model-provider` / `MODEL_API_PROVIDER`
(`anthropic`, `openai`, `custom`, `fireworks`, `mistral`, `redpill`), e.g. to
talk Anthropic Messages to the mock server on `localhost`.

---

## Quickstart

### Build

Clone and build all binaries:

```bash
git clone https://github.com/ElusAegis/vet-your-agent.git
cd vet-your-agent
cargo build --release
```

The binaries will appear under `target/release/`:
- `ai-passport` - Main CLI for proving and verifying
- `notary` - Local TLSNotary server
- `model-server` - Mock model server for testing
- `proxy-server` - Attestation proxy server

### Environment Setup

Create a `.env` file (see `.env.example`):

```bash
# Required: API credentials
MODEL_API_DOMAIN=api.anthropic.com
MODEL_API_PORT=443
MODEL_API_KEY=your-api-key-here

# Optional: Notary configuration (for TLS provers)
NOTARY_TYPE=ephemeral        # or remote_non_tls / remote with the `notary` binary
NOTARY_DOMAIN=localhost
NOTARY_PORT=7047
# TLSN_EXTRA_ROOT_CA=certs/ca.pem   # trust a self-signed model API CA

# Optional: Proxy configuration (for proxy prover)
PROXY_HOST=localhost
PROXY_PORT=8443
```

---

## CLI Usage

The CLI has two main commands: `prove` and `verify`.

### 1. Prove an Interaction

Start a session with a model, interact, and generate a cryptographic proof.

#### Using TLS Single-Shot Prover (default)

Best for short conversations where you want one proof at the end:

```bash
cargo run --release --bin ai-passport -- prove --prover tls-single
```

#### Using TLS Per-Message Prover

Best for longer conversations with per-message proofs:

```bash
cargo run --release --bin ai-passport -- prove --prover tls-per-message
```

#### Using Proxy Prover

Best for low-latency scenarios with a trusted attestation proxy:

```bash
cargo run --release --bin ai-passport -- prove --prover proxy --proxy-host proxy.example.com --proxy-port 8443
```

#### Using Direct Prover (No Proof)

For development and testing without cryptographic overhead:

```bash
cargo run --release --bin ai-passport -- prove --prover direct
```

#### Example Session

```
$ cargo run --release --bin ai-passport -- prove

◆ Welcome to the AI Passport CLI ◆
Create and verify cryptographic proofs of model conversations.

✔ Model Inference API · api.anthropic.com:443/v1/messages
✔ Model ID · claude-sonnet-4-5-20250929
✔ Configuration complete ✔

💬 Your message [↑ 3.9KB | ↓ 15.9KB]
(type 'exit' to end):
> Hello, what is 2+2?

🤖 Assistant's response:
(claude-sonnet-4-5-20250929) 2+2 equals 4.

💬 Your message [↑ 3.8KB | ↓ 15.8KB]
(type 'exit' to end):
> exit

✔ Proof successfully saved
📂 proofs/tls_claude-sonnet-4-5-20250929_single_shot_1733612345.json
```

### 2. Verify a Proof

Check that a saved proof corresponds to an authentic TLS-notarized session:

```bash
cargo run --release --bin ai-passport -- verify proofs/your_proof_file.json
# non-interactive: only accept presentations signed by these notary keys
cargo run --release --bin ai-passport -- verify proofs/your_proof_file.json --expect-key 0x02...
```

Example output:

```
◆ Welcome to the AI Passport CLI ◆

✔ 📂 Proof file path · proofs/tls_claude-sonnet-4-5-20250929_single_shot_1733612345.json

🔑 Verifying presentation with key 0x037b48f1...
✔ Successfully verified bytes from a session with api.anthropic.com at 2025-12-07 13:31:04 UTC

📤 Messages sent:
POST /v1/messages HTTP/1.1
Host: api.anthropic.com
...

📥 Messages received:
HTTP/1.1 200 OK
{"id":"msg_01...","model":"claude-sonnet-4-5-20250929",...}
```

---

## CLI Options Reference

### Prove Command

```bash
ai-passport prove [OPTIONS]
```

| Option | Env Variable | Default | Description |
|--------|--------------|---------|-------------|
| `--prover` | `PROVER` | `tls-single` | Prover type: `direct`, `proxy`, `tls-single`, `tls-per-message` |
| `--model-id` | - | (interactive) | Model ID to use |
| `--env-file` | `APP_ENV_FILE` | `.env` | Path to environment file |

#### Notary Options (for TLS provers)

| Option | Env Variable | Default | Description |
|--------|--------------|---------|-------------|
| `--notary-type` | `NOTARY_TYPE` | `ephemeral` | Notary mode: `ephemeral` (in-process, public test key — testing only), `remote_non_tls`, `remote` (TLS) |
| `--notary-domain` | `NOTARY_DOMAIN` | `localhost` | Notary server domain |
| `--notary-port` | `NOTARY_PORT` | `7047` | Notary server port |
| - | `TLSN_EXTRA_ROOT_CA` | - | PEM file with extra root CAs for the model API (prove, verify and notary) |
| `--notary-max-sent-bytes` | `NOTARY_MAX_SENT_BYTES` | `4096` | Max bytes to send |
| `--notary-max-recv-bytes` | `NOTARY_MAX_RECV_BYTES` | `16384` | Max bytes to receive |
| `--notary-network-optimization` | `NOTARY_NETWORK_OPTIMIZATION` | `latency` | Optimization: `latency` or `bandwidth` |

#### Proxy Options (for proxy prover)

| Option | Env Variable | Default | Description |
|--------|--------------|---------|-------------|
| `--proxy-host` | `PROXY_HOST` | `localhost` | Proxy server host |
| `--proxy-port` | `PROXY_PORT` | `8443` | Proxy server port |

---

## Components

### Attestation Proxy Server

The proxy server (`proxy-server`) provides a lightweight alternative to TLS notarization. It forwards requests to backend APIs while recording a transcript, which can be attested with a signature.

```bash
proxy-server --cert cert.pem --key key.pem --signing-key signing.pem --listen 0.0.0.0:8443
```

To get an attestation, clients send a request to `/__attest` after their conversation.

### Notary Server

Built on TLSNotary `v0.1.0-beta.1`. Since `v0.1.0-alpha.13` TLSNotary no longer
ships a `notary-server` (and the public `notary.pse.dev` endpoints do not speak
this protocol), so this repository runs its own verifier-as-notary:

```bash
# a signing key (PKCS#8 PEM, secp256k1); its compressed public key is printed at startup
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out my-notary.key
# plain TCP on :7047, signs attestations with secp256k1 (SHA-256)
cargo run --release --bin notary -- --signing-key my-notary.key
# Ethereum-friendly signatures (keccak256, r||s||v, ecrecover-compatible) and TLS
cargo run --release --bin notary -- --signing-key my-notary.key --sig-alg secp256k1eth \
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
| `--session-timeout-secs` | `NOTARY_SESSION_TIMEOUT_SECS` | `900` | Longest session; an interactive `tls-single` chat is one session |

`notary --help` lists every flag.

### Mock Model Server

For testing without real API credentials. It serves `GET /v1/models`,
`POST /v1/chat/completions` (OpenAI shape) and `POST /v1/messages`
(Anthropic shape) over TLS:

```bash
MODEL_SERVER_TLS_CERT=cert.pem MODEL_SERVER_TLS_KEY=key.pem cargo run --release --bin model-server
```

A request (on `/v1/messages` or `/v1/chat/completions`) whose user message
carries a `GUARD-CONTEXT` line gets a deterministic ```` ```guard ```` block
(`MODEL_SERVER_GUARD_POLICY`: `first-candidate`, `no-action`,
`candidate:<id>`), so the agent's GUARD mode runs offline. Such a request must
have the GUARD v1.1 shape (only `model`, `system`, `messages`, `max_tokens`,
`temperature`, `stream: false`; one user message), or the mock answers 400.

`MODEL_SERVER_CHUNKED=1` makes both completion routes answer with
`transfer-encoding: chunked` (at least 3 chunks), as api.anthropic.com does.

When the trader's `decide` tool has an `amount` argument, a buy carries the
whole USDC written in the file `MODEL_SERVER_TRADE_AMOUNT_FILE` (read at each
decision; default 1000), and a hold carries `"0"`. guard's
`scripts/backtest-trading.sh` sets it per slot.

---

## Sample Agent (VeriTrade)

The repository includes a **trading agent** (`agent/`), the VeriTrade case
study of the paper: periodic portfolio decisions with the model call proven by
TLSNotary (Web Proof) and public price/market tools optionally fetched through
the attestation (TEE) proxy.

Configuration lives in `agent.toml` (or `--config`; documented example:
[`agent/agent.example.toml`](agent/agent.example.toml)) and can be overridden
by environment variables and flags (`agent --help`). The API key is read only
from `MODEL_API_KEY`. There are no built-in deployment hosts: the TEE proxy
defaults to `localhost:8443` (`[proxy]`, `PROXY_HOST`/`PROXY_PORT`), the
notary to the in-process ephemeral one (`[notary]`, `NOTARY_*`).

Two modes:

- **`trade`** (default): the original loop. Each round fetches the portfolio,
  CoinGecko prices and Polymarket markets, asks the model for JSON trades and
  applies them to a simulated portfolio.
- **`guard`**: one decision per slot, emitted as a **GUARD action envelope**
  (spec v1.1) for [GUARD](https://github.com/ElusAegis/guard) (checked by its SP1 slot proof; the attester was
  removed on 22 Dec 2026):
  the `GUARD-CONTEXT` line (chain, account, slot from the account's
  `nextSlot()`, window within the AID's freshness bounds, `blockNumber` and
  `inputCommitment` of a recent block), the AID's exact system prompt, model,
  temperature and max_tokens, a menu of permitted swaps on a mock DEX encoded
  as complete intents, and exactly one ```` ```guard ```` block in the reply.
  One request per `tls-single` session; the presentation discloses everything
  except the API key. Output per slot: `<out_dir>/slot-<n>/manifest.json` plus
  the presentation. The ephemeral notary (public test key) is refused unless
  `--insecure-test-notary`. See [docs/guard-trading.md](docs/guard-trading.md).

The portfolio is simulated (state file, decisions applied) or read from chain
(`portfolio.source = "rpc"`: ERC-20 `balanceOf` via `eth_call`).

```bash
# trade mode, direct prover, tools fetched directly
MODEL_API_KEY=... cargo run --release --bin agent -- --api-domain api.anthropic.com
# tools through the attestation proxy
cargo run --release --bin proxy-server -- --cert cert.pem --key key.pem --signing-key signing.pem &
cargo run --release --bin agent -- --tool-attestation proxy --proxy-host localhost
# GUARD mode from a config file: slot from nextSlot(), freshness block from RPC
cargo run --release --bin agent -- --config agent.toml --mode guard \
  --rpc-url http://127.0.0.1:8545
```

In attested mode the tool fetches produce attestations (under `proofs/` and `attestations/`),
proving the data came from the actual API endpoint.

Network tests (CoinGecko, Polymarket) are `#[ignore]`d; run them with
`cargo test -p agent -- --ignored`.

---

## Benchmarks and experiments

[`experiments/`](experiments/README.md) reproduces the prover-overhead
measurements offline (mock model server, local notary, no API keys) and keeps
the results in git:

```bash
cargo build --release --bins
experiments/run-mock.sh my-run     # -> experiments/results/my-run/
```

The paper's runs against real providers use the same harness
(`automated-benchmarks`, configured by environment variables; see
`cli/src/bin/automated/main.rs`) and `cli/scripts/analyze_benchmarks.py`.

---

## Development & Testing

### Local Development Setup

1. Start the mock model server:
   ```bash
   cargo run --bin model-server
   ```

2. Start a local notary (optional, for TLS provers; or use `--notary-type ephemeral`):
   ```bash
   cargo run --bin notary -- --insecure-test-key   # local testing only
   ```

3. Start the proxy server (optional, for proxy prover):
   ```bash
   cargo run --bin proxy-server -- --cert cert.pem --key key.pem --signing-key signing.pem
   ```

4. Run the CLI:
   ```bash
   cargo run --bin ai-passport -- prove --prover direct
   ```

### Running Tests

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
# offline end-to-end: every notary mode, secp256k1eth, and the agent in GUARD mode
cargo build --release --bins && scripts/e2e-local.sh target/release
```

---

## Roadmap

- **TEE Integration**: Full support for Trusted Execution Environment attestations
- **Distributed Notaries**: MPC-backed notary pools for decentralized trust
- **AID Integration**: Export/import formal Agent Identity Documents
- **Extended Tools**: Support for non-LLM APIs and compositional traces
- **Proof Explorers**: Integration with TLSNotary Explorer for public inspection

---

## References

- Grigor et al., *Agent Proofs: Scalable and Practical Verification of AI Autonomy*. ICML Workshop 2025.
- Grigor et al., *VET Your Agent: Towards Host-Independent Autonomy via Verifiable Execution Traces*. [arXiv:2512.15892](https://arxiv.org/abs/2512.15892).
- [TLSNotary Documentation](https://tlsnotary.org/about)

---

## License

This project is licensed under the MIT License - see the LICENSE file for details.
