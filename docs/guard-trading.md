# VeriTrade in GUARD mode

The sample agent (`agent/`) can run as the trading agent of the VET paper's
VeriTrade case study: once per *slot* it makes one authenticated portfolio
decision, proven with a TLSNotary Web Proof of the model call, and emits it as
a **GUARD action envelope** that the GUARD attester
([ElusAegis/guard](https://github.com/ElusAegis/guard)) turns into an on-chain
`Intent` (or `NoAction`) for `GuardAccount`.

The shared contract is the *GUARD action envelope v1* spec (AID JSON,
`GUARD-CONTEXT` line, a single ```` ```guard ```` block). This page describes
what the agent does to meet it and the choices it makes where the spec leaves
room.

## Flow per slot

1. **Freshness block.** `eth_getBlockByNumber("latest")` on `guard.rpc_url`
   (the agent also checks `eth_chainId`), or an offline block
   (`block_number`, `block_hash`, `block_timestamp`).
   `inputCommitment = keccak256(abi.encode(uint256 number, bytes32 hash))`.
2. **Window.** `notBefore = block.timestamp` (so `notBefore >=` the block's
   timestamp by construction), `deadline = max(now, notBefore) + validity_secs`.
3. **Inputs.** Portfolio (simulated state file, or ERC-20 `balanceOf(account)`
   via RPC) and the enabled tools: `coingecko` prices (direct, or through the
   attestation/TEE proxy with `tools.attestation = "proxy"`), `polymarket`
   markets. Prices from the price tool override the configured fallbacks.
4. **Menu.** Every ordered pair of configured assets x `fractions_bps` of the
   input balance becomes one complete intent on the mock DEX (below).
5. **Request.** One Anthropic Messages request: `model = aid.model.model`,
   `system =` the exact bytes of `guard.system_prompt` (checked against
   `aid.systemPromptSha256` before sending), first user message =
   `GUARD-CONTEXT ...` line, the data, the menu and the answer instructions.
   The agent refuses to start if the configured API domain is not
   `aid.model.server` or the provider's path is not `aid.model.path`.
6. **Proof.** The configured prover (normally `tls-single` with a notary that
   signs `secp256k1eth`) writes the presentation. Only the API-key header is
   redacted; the request line, body (system prompt, GUARD-CONTEXT) and the
   whole response body (the guard block) are disclosed.
7. **Envelope.** The reply must contain exactly one ```` ```guard ```` block
   with `{"intent": {...}}` or `{"noAction": true, "reason": ...}`. The agent
   checks the target against `aid.actions.targets` and whether the intent is
   one of the offered candidates (mismatches are recorded under `problems`).
8. **Output.** `<out_dir>/slot-<slot>/` holds the presentation(s) and
   `manifest.json`. A simulated portfolio is updated with the chosen swap and
   saved, so the next slot sees it.

A slot that already has a manifest is never decided again (unless `--force`,
for testing): the attester signs at most one outcome per `(account, slot)`,
and the agent does not offer a rerun-until-favourable path either.

## Calldata mapping: a menu of pre-encoded intents

The envelope must carry raw `target/value/data/gasLimit`, and it must be in
the model's (notarised) reply, so the agent cannot encode calldata *after* the
model answers. Two sound options:

- let the model ABI-encode calldata itself under AID constraints, or
- have the agent deterministically encode a small menu of permitted actions,
  put them in the (notarised) prompt, and let the model choose by copying one.

The agent uses the **menu**. LLMs are unreliable at hex ABI encoding, and an
encoding mistake would silently trade the wrong amount; copying a string is
reliable and checkable (the agent flags any intent that is not byte-for-byte
one of the candidates). The attester needs no trading knowledge: it sees an
ordinary intent whose target is in the AID, and the disclosed prompt shows the
full menu the model chose from. Expressiveness is limited to the menu, which is
the point of a guarded agent. `noAction` is always available.

### Mock DEX interface

```solidity
// Target in aid.actions.targets. value is always 0.
function swap(address tokenIn, address tokenOut, uint256 amountIn, uint256 minOut)
    external returns (uint256 amountOut);
// selector: keccak256("swap(address,address,uint256,uint256)")[:4]
```

Encoding: standard ABI, `selector || tokenIn || tokenOut || amountIn || minOut`
(4 + 4x32 bytes). A mock for tests only needs to pull `amountIn` of `tokenIn`
from `msg.sender` (the `GuardAccount`, after an `approve`), send back
`amountOut >= minOut` of `tokenOut` at a fixed rate, and revert otherwise.

For each candidate: `amountIn = floor(balance_raw * bps / 10000)`;
`minOut = floor(amountIn_tokens * priceIn / priceOut * (1 - slippage_bps/10000) * 10^decimalsOut)`.
Candidates are numbered `a1, a2, ...` in a fixed order (assets in config order,
then output asset, then fraction), so the same inputs give the same menu.

### The prompt's candidate lines

```text
## Permitted actions
- a1: swap 2500.000000 USDC (~$2500.00, 25% of balance) -> at least 1.237500 WETH
...
CANDIDATE a1 {"intent":{"data":"0x...","gasLimit":200000,"target":"0x...d1","value":"0"}}
```

The mock model server (`model-server`, `/v1/messages`) answers any request
whose first user message has a `GUARD-CONTEXT` line by copying the first
`CANDIDATE` line into a ```` ```guard ```` block
(`MODEL_SERVER_GUARD_POLICY=first-candidate`, the default), or with
`no-action`, or `candidate:<id>`.

## Manifest (`vet-guard-manifest/1`)

| field | |
|---|---|
| `slot`, `guardContextLine`, `context` | the exact line sent, and its fields plus the block behind `inputCommitment` |
| `aid` | path, `aidHash = keccak256(JCS(aid))`, name, notary keys |
| `model`, `systemPromptSha256`, `prover` | what was called and how it was proven |
| `presentations` | presentation file(s), relative to the manifest's directory |
| `guardBlock`, `envelope` | the block's text as the model wrote it, and its decoding |
| `chosenCandidate`, `candidates`, `problems` | menu bookkeeping and any checks that failed |
| `portfolioBefore`, `portfolioAfter`, `modelReply`, `createdAt` | inputs and effect |

The attester should rely only on the presentation (and the AID); the manifest
is a convenience index.

## Running it

Offline, as in `scripts/e2e-local.sh` (mock model server with a throw-away CA,
in-process notary, fixed block):

```bash
cargo build --release --bins
# terminal 1: mock model API on https://localhost:3443 (see e2e-local.sh for the CA)
MODEL_SERVER_TLS_CERT=fullchain.pem MODEL_SERVER_TLS_KEY=server.key \
  MODEL_API_PORT=3443 MODEL_API_KEY=dev target/release/model-server
# terminal 2
export TLSN_EXTRA_ROOT_CA=ca.pem MODEL_API_KEY=dev
target/release/agent --config agent.toml           # mode = "guard" in the file
target/release/ai-passport verify guard-out/slot-100/tls_*.json --accept-key
```

Against Anthropic and a local chain (anvil), with a standalone notary:

```bash
target/release/notary --signing-key notary.key --sig-alg secp256k1eth &
export MODEL_API_KEY=sk-ant-...
cp agent/agent.example.toml agent.toml   # edit addresses, aid, rpc_url
target/release/agent --mode guard --rpc-url http://127.0.0.1:8545 --rounds 3 --round-delay 3600
```

The AID must list the notary's compressed public key (printed at startup) in
`notaryKeys`; `agent/guard/aid.example.json` is a template with the
`systemPromptSha256` of `agent/guard/system-prompt.txt`.
