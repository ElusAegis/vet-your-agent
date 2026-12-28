# VET Your Agent

A person who runs an AI agent for you can change what it says. This repository makes a proof of which model answered, and
what, without trusting the computer that ran the agent. It implements the paper
[VET Your Agent: Towards Host-Independent Autonomy via Verifiable Execution Traces](https://arxiv.org/abs/2512.15892).

> Research prototype, not audited by an outside firm. The proof shows what a model's API sent, not that the answer is right.

## How it works

```mermaid
flowchart LR
  A["Your computer<br/>runs the agent"] <-- "encrypted connection" --> M["Model API<br/>such as Claude"]
  N["Notary"] -- "takes part in the connection,<br/>sees only encrypted data" --- A
  N -- "signs what was sent" --> P["Proof"]
  P --> V["Anybody<br/>checks it"]
```

The notary and your computer hold the connection's keys together ([TLSNotary](https://tlsnotary.org)), so your computer can't
make up a reply that the server didn't send. **You trust the notary not to work with whoever runs the agent.** The API key stays hidden.

## Try it

You need [Rust](https://rustup.rs/) and an API key for Anthropic, OpenAI (through RedPill), Mistral or Fireworks.
On Linux, also install a C compiler, `pkg-config` and the OpenSSL headers (`apt install build-essential pkg-config libssl-dev`).

```bash
git clone https://github.com/ElusAegis/vet-your-agent.git && cd vet-your-agent
cp .env.example .env                                        # then put your key into it
cargo run --release --bin ai-passport -- prove              # chat, then type "exit"
cargo run --release --bin ai-passport -- verify proofs/<file>.json
```

The notary runs inside the same program here, with a test key that everybody knows. That is fine for a first look, but such a
proof convinces nobody else. [docs/CLI.md](docs/CLI.md) shows how to run a real one.

## Use it

| I want to | Read |
|---|---|
| prove chats, choose a way to prove, run a notary or a proxy | [docs/CLI.md](docs/CLI.md) |
| let an agent act from an Ethereum wallet, for example trade or vote | [docs/AGENT.md](docs/AGENT.md), with [GUARD](https://github.com/ElusAegis/GUARD) (not public yet) |
| repeat the measurements | [experiments/](experiments/README.md) |

## What is where

| Folder | Holds |
|---|---|
| `cli/` | the `ai-passport` program, and the library that proves and verifies |
| `agent/` | the trading agent, and the agent for GUARD accounts |
| `aid/` | the document that says who a GUARD agent is and what it may do: format, checks, hash, for Rust and for websites |
| `notary/` | a small notary server around TLSNotary's unmodified library |
| `proxy-server/` | a proxy that signs what passes through it: faster, but you trust the proxy |
| `model-server/` | a stand-in for the model API, for tests |

## Test

```bash
cargo test --workspace --locked
cargo build --release --bins && scripts/e2e-local.sh target/release     # all parts together, offline
```

## References

- Grigor et al., *VET Your Agent*, [arXiv:2512.15892](https://arxiv.org/abs/2512.15892)
- Grigor et al., *Agent Proofs: Scalable and Practical Verification of AI Autonomy*,
  [ICML 2025 workshop](https://openreview.net/forum?id=3vC8POdixP)

## Licence

Meant to be MIT. The licence file is still missing, so ask before you reuse the code.
