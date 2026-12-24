# VeriTrade in GUARD mode

> **Attester removed (22 Dec 2026).** The GUARD repository's `guard-attester` is gone; its SP1 slot proof
> (`ZkSlotVerifier`, guard `docs/ZK-SLOT.md`, `scripts/demo-zk.sh`) is the main check. "Attester" below means a
> Profile A/B validator.

The sample agent (`agent/`) can run as the trading agent of the VET paper's
VeriTrade case study: once per *slot* it makes one authenticated portfolio
decision, proven with a TLSNotary Web Proof of the model call, and emits it as
a **GUARD action envelope** that the GUARD attester
([ElusAegis/guard](https://github.com/ElusAegis/guard)) turns into an on-chain
`Intent` (or `NoAction`) for `GuardAccount`.

The shared contract is the *GUARD action envelope v1.1* spec (AID JSON,
`GUARD-CONTEXT` line, a single ```` ```guard ```` block). This page describes
what the agent does to meet it and the choices it makes where the spec leaves
room.

## Flow per slot

1. **Slot.** `nextSlot()` of the `GuardAccount` at `guard.account`
   (`eth_call`, selector `0x448bdfd7`) on `guard.rpc_url`; offline, `--slot`
   (or `guard.slot`) gives it explicitly (consecutive slots for `--rounds`).
   With both, a mismatch is warned about: the attester checks `nextSlot()`
   online. A slot with a local manifest is never decided again (see below),
   so with RPC the next round needs the previous outcome submitted first.
2. **Freshness block.** `eth_getBlockByNumber("latest")` (the agent also
   checks `eth_chainId`), or an offline block (`block_number`, `block_hash`,
   `block_timestamp`). `inputCommitment = keccak256(abi.encode(uint256 number,
   bytes32 hash))`, and the line carries `blockNumber=<number>` right before it
   so the attester fetches that one block.
3. **Window** (spec v1.1 rule 5, `ts` = block timestamp, `t` = notarised
   session time). `notBefore = ts`; `deadline = now + min(validity_secs,
   aid.freshness.maxDecisionAgeSecs)`. Before proving, the agent refuses a
   block with `now - ts > maxStalenessSecs` or `ts > now + 30`; after proving
   it re-checks `ts <= t + 30`, `t - ts <= maxStalenessSecs`, `t <= deadline`
   and `deadline - t <= maxDecisionAgeSecs` against the presentation's time.
   It opens no session unless `deadline - now` holds 120 s of sessions plus
   the account's 300 s delivery retry window (420 s; with a pinned context
   too): evidence delivered inside the retry window never excuses an abort,
   so a shorter window would leave every failed delivery slashable (audit
   recheck 3, N4). An account whose verifier is a `ZkSlotVerifier` also needs
   `[guard] zk_proving_secs` (at least 60) and room for two proofs. Whether it
   is one is read from the verifier: only a reverted `config(account,
   aidHash)` means "no"; any other RPC error (a rate limit) stops the slot
   (O-6).
4. **Inputs.** Portfolio (simulated state file, or ERC-20 `balanceOf(account)`
   via RPC) and the enabled tools: `coingecko` prices (direct, or through the
   attestation/TEE proxy with `tools.attestation = "proxy"`), `polymarket`
   markets. Prices from the price tool override the configured fallbacks. With
   a `[market]` section the prices come from a Uniswap v3 pool instead (see
   "Prices from a Uniswap v3 pool"). With `rpc` balances the menu starts from
   the exact raw balance, so a 100% trade never asks for more than the account
   holds.
5. **Menu.** Every ordered pair of configured assets x `fractions_bps` of the
   input balance becomes one complete intent on `guard.venue` (below). Only
   candidates whose `(target, selector)` is in `aid.actions.calls` (or, for an
   AID without `calls`, whose target is in `aid.actions.targets`) are offered;
   the agent refuses to start if the venue's swap function on `guard.target` is
   not permitted.
   With `aid.actions.swapPolicy` (below) the menu is further limited to the
   policy's tokens, sizes and slippage, and a `[guard]` menu that asks for
   more is refused at startup. No candidate ever has `minOut = 0`.
6. **Request** (rule 2). One request in one TLS session (`prover = tls-single`
   is required): `model = aid.model.model`, `temperature =
   aid.model.temperature`, `max_tokens = aid.model.maxTokens`, the exact bytes
   of `guard.system_prompt` (checked against `aid.systemPromptSha256`) as
   `system` (Anthropic) or one leading `system` message (OpenAI shape), and
   exactly one `user` message with string content: the `GUARD-CONTEXT` line,
   the data, the menu and the answer instructions. No other top-level keys
   (Anthropic adds `"stream": false`). The agent refuses to start if the API
   domain is not `aid.model.server` or the provider's path is not
   `aid.model.path`.
7. **Proof** (rule 3). The notary must sign `secp256k1eth` with a key listed
   in `aid.notaryKeys`. The presentation commits to and discloses every byte
   of the request and the response except one contiguous range: the value of
   the auth header (`x-api-key`, or `authorization` for OpenAI-style
   providers). The agent then verifies its own presentation and checks it as
   the attester will: key, server name, exactly one request (its
   `content-length` is the rest of the sent bytes), body shape and values,
   redaction, exactly one well-formed response, session time. The response may
   be chunked (api.anthropic.com always is); the chunk framing is disclosed too.
8. **Envelope.** The reply must contain exactly one ```` ```guard ```` block
   with `{"intent": {...}}` or `{"noAction": true, "reason": ...}`. An intent
   must be byte-for-byte one of the offered candidates and permitted by
   `aid.actions`.
9. **Output.** `<out_dir>/slot-<slot>/` holds the presentation
   (`tls_<model>_single_shot_<unix time>.json`) and `manifest.json`. If any
   check in 3, 7 or 8 failed the manifest says `"accepted": false` with the
   `problems`, the agent exits with an error and the simulated portfolio is
   left alone; otherwise a simulated portfolio is updated with the chosen swap
   and saved, so the next slot sees it.

A slot that already has a manifest is never decided again (unless `--force`,
for testing): the attester signs at most one outcome per `(chainId, account,
agentId, aidHash, slot)`, and the agent does not offer a
rerun-until-favourable path either (see the residual below).

### The test notary

The in-process `ephemeral` notary signs with TLSNotary's public test key
(`0x037b48f1...071b06e7`, `cli/fixtures/ephemeral_notary.pub`): anyone can
produce presentations under it. GUARD mode refuses the ephemeral notary, an
AID that lists that key, and a presentation signed by it, unless
`--insecure-test-notary` (env `GUARD_INSECURE_TEST_NOTARY`) is set. Use a
standalone `notary --signing-key <your key>` instead; the e2e test generates a
fresh key per run and uses the test notary only in one case that passes the
flag explicitly.

## AID (`guard-aid/1.1`)

```json
{
  "version": "guard-aid/1.1",
  "name": "veritrade-demo",
  "model": {"server": "api.anthropic.com", "path": "/v1/messages", "model": "claude-sonnet-5-5",
            "temperature": 0, "maxTokens": 1024},
  "systemPromptSha256": "0x<sha256 of the exact system prompt bytes>",
  "tools": [{"name": "coingecko_price", "proof": "tee-proxy"}],
  "notaryKeys": ["0x<compressed secp256k1 key of your notary>"],
  "freshness": {"maxStalenessSecs": 120, "maxDecisionAgeSecs": 600},
  "actions": {
    "targets": ["0x00000000000000000000000000000000000000d1"],
    "calls": [{"target": "0x00000000000000000000000000000000000000d1", "selector": "0xfe029156"}],
    "swapPolicy": {
      "tokens": ["0x00000000000000000000000000000000000000c1", "0x00000000000000000000000000000000000000e1"],
      "maxAmountIn": {"0x00000000000000000000000000000000000000c1": "5000000000",
                      "0x00000000000000000000000000000000000000e1": "2000000000000000000"},
      "maxSlippageBps": 100,
      "maxFractionBps": 5000
    }
  }
}
```

`aidHash = keccak256(JCS(aid))` (RFC 8785). The agent's canonicaliser handles
integers up to 2^53 and plain decimals (a `temperature` of `0.7` is written
`0.7`, `0.0` as `0`); numbers that need an exponent are rejected. `v1` AIDs
are rejected. `actions.targets` stays for compatibility; `actions.calls` wins
when present (`0xfe029156` is `swap(address,address,uint256,uint256)`).
`agent/guard/aid.example.json` is a template.

### `actions.swapPolicy` (optional, v1.1)

Bounds on the swaps the agent may offer, mirroring the on-chain `SwapPolicy`
the guard contracts enforce. Like every AID field it is covered by `aidHash`,
so loosening it changes the agent's identity.

| field | meaning |
|---|---|
| `tokens` | addresses that may be `tokenIn` or `tokenOut`; non-empty, no duplicates |
| `maxAmountIn` | `{token: "decimal raw units"}`: cap on `amountIn` per input token (up to 2^128-1). Keys must be in `tokens`. A token without an entry may be bought but never sold |
| `maxSlippageBps` | `minOut >= quote * (10000 - maxSlippageBps) / 10000`; must be below 10000 |
| `maxFractionBps` | largest trade as a share of the input balance, 1..=10000 |

When it is present, the agent's menu only contains swaps between `tokens`,
with `fraction <= maxFractionBps`, `amountIn <= maxAmountIn[tokenIn]` (larger
candidates are dropped, not resized), and `minOut` computed with the
configured `slippage_bps <= maxSlippageBps`. The configured menu is checked
at startup and **refused, not clamped**, if it asks for more: a
`fractions_bps` entry above `maxFractionBps`, `slippage_bps` above
`maxSlippageBps`, or a `[[portfolio.assets]]` address outside `tokens`.

Independently of the policy, GUARD mode never builds an intent with
`minOut = 0`: `slippage_bps >= 10000` is refused at startup, dust swaps whose
`minOut` rounds to 0 are left out of the menu, and an envelope with
`minOut = 0` would be recorded as a problem. A host config such as
`fractions_bps = [10000]`, `slippage_bps = 10000` (which would offer
`swap(USDC, WETH, <whole balance>, 0)` for honest attesters to sign) stops
the agent before any request is made.

The policy keeps honest runs from producing intents the chain will reject.
It is not the security boundary: a dishonest host can run a patched agent,
so the on-chain `SwapPolicy` is what actually stops a draining swap.

## Calldata mapping: a menu of pre-encoded intents

The envelope must carry raw `target/value/data/gasLimit`, and it must be in
the model's (notarised) reply, so the agent cannot encode calldata *after* the
model answers. Two sound options:

- let the model ABI-encode calldata itself under AID constraints, or
- have the agent deterministically encode a small menu of permitted actions,
  put them in the (notarised) prompt, and let the model choose by copying one.

The agent uses the **menu**. LLMs are unreliable at hex ABI encoding, and an
encoding mistake would silently trade the wrong amount; copying a string is
reliable and checkable (an intent that is not byte-for-byte one of the
candidates is an error). The attester needs no trading knowledge: it sees an
ordinary intent whose target is in the AID, and the disclosed prompt shows the
full menu the model chose from. Expressiveness is limited to the menu, which is
the point of a guarded agent. `noAction` is always available.

### Mock DEX interface

```solidity
// (target, selector 0xfe029156) in aid.actions.calls. value is always 0.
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

### Uniswap v3 venue

```toml
[guard]
target = "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45"  # SwapRouter02
venue = "uniswap-v3"                                   # default: "mock"
pool_fee = 500                                         # 0.05% pool
gas_limit = 300000
```

The calldata is `exactInputSingle` of SwapRouter02:

```solidity
// (target, selector 0x04e45aaf) in aid.actions.calls. value is always 0.
function exactInputSingle((address tokenIn, address tokenOut, uint24 fee, address recipient,
    uint256 amountIn, uint256 amountOutMinimum, uint160 sqrtPriceLimitX96) params)
    external returns (uint256 amountOut);
```

- `recipient` is `guard.account`. `sqrtPriceLimitX96` is 0, so
  `amountOutMinimum` is the only price bound.
- The account must approve the router for each input token.
- `amountIn`, `minOut`, the AID call check and `swapPolicy` work as for the
  mock.
- `minOut` comes from the pool's mid price. `slippage_bps` must cover the pool
  fee and the price impact, or the swap reverts.

### Prices from a Uniswap v3 pool

```toml
[market]
source = "uniswap-v3"
pool = "0x88e6A0c2dDD26FEEb64F039a2c41296FcB3f5640"
base = "WETH"      # symbol in [[portfolio.assets]] that the pool prices
quote = "USDC"     # numeraire, valued at 1.0
history_blocks = [300, 1800, 7200, 21600, 50400]
# anchor_block = 26464163   # default: the freshness block; --market-block overrides
```

The agent reads `slot0()` with `eth_call` through `guard.rpc_url`. The current
price is the one at the anchor block. Each `history_blocks` entry is a look-back
from the anchor. The prices of `base` and `quote` replace any configured
`price_usd`. The prompt gets one compact table:

```text
## Market: WETH/USDC (Uniswap v3 pool, block 26464163)
Price now: 1435.10
blocks ago | hours ago | price | change to now
300 | 1.0 | 1431.52 | +0.25%
```

- A failed read stops the slot. The agent never falls back to a configured
  price.
- The pool's `token0()` and `token1()` must be the configured `base` and
  `quote`, in either order. The assets' configured `decimals` scale the price.
- `[market]` needs `mode = "guard"` and `guard.rpc_url`. It refuses the
  `coingecko` tool, which is a second price source. It also refuses
  an AID with a `trace` section, because the proven trace is the only data there.
- **On a fork**, pass `--market-block <N>` (env `GUARD_MARKET_BLOCK`) with the
  historical block. Local blocks on top of the fork would shift every look-back.
- **In a backtest**, set `[tools] enabled = ["portfolio"]`. `polymarket` returns
  today's data, which the simulated date must not see.
- `slot0()` is a spot price. One large trade in the same block can move it, so
  it is not a manipulation-resistant oracle.

### Model settings for a real API

- `claude-haiku-4-5`: `temperature` 0 is accepted and thinking is off.
- `claude-haiku-5-5`: only `temperature` 1 is accepted, so the AID must say 1.
  Thinking is on by default and counts towards `maxTokens`: use at least 4096.
  The agent reads the `text` blocks of the reply and skips `thinking` blocks.
- The byte budgets grow by themselves: the request budget is at least the
  message, the system prompt and 4 KiB, and the response budget is at least
  `7 * maxTokens`. `max_request_kib` and `max_response_kib` only raise them.

### The prompt's candidate lines

```text
## Permitted actions
- a1: swap 2500.000000 USDC (~$2500.00, 25% of balance) -> at least 1.237500 WETH
...
CANDIDATE a1 {"intent":{"data":"0x...","gasLimit":200000,"target":"0x...d1","value":"0"}}
```

The mock model server (`model-server`, `/v1/messages` and
`/v1/chat/completions`) answers any request whose user message has a
`GUARD-CONTEXT` line by copying the first `CANDIDATE` line into a
```` ```guard ```` block (`MODEL_SERVER_GUARD_POLICY=first-candidate`, the
default), or with `no-action`, or `candidate:<id>`. It answers 400 to such a
request that breaks the v1.1 shape (extra top-level keys, `stream: true`,
missing `temperature`/`max_tokens`, more than one user message, a
`developer` message, ...), on both routes.

## Manifest (`vet-guard-manifest/1.1`)

| field | |
|---|---|
| `slot`, `accepted`, `problems` | whether every agent-side check passed, and the failures otherwise |
| `guardContextLine`, `context` | the exact line sent, and its fields plus the block behind `inputCommitment` |
| `aid` | path, `aidHash = keccak256(JCS(aid))`, name, notary keys, freshness bounds |
| `model`, `systemPromptSha256`, `prover` | what was called (with temperature and maxTokens) and how it was proven |
| `notary` | the presentation's notary key, signature algorithm, session time, and whether `--insecure-test-notary` was set |
| `sessionStart` | with the session label: the notary-signed start (`chainId`, `account`, `slot`, `host`, `startedAt`, `signature`, `notary`, `file`) and, since v1.2, `drandRound`, `drandSignature`, `nonce`, `clientRandom`, `finishedAt`, `roundTime`, `drandChain` |
| `presentations` | the one presentation file, relative to the manifest's directory |
| `guardBlock`, `envelope` | the block's text as the model wrote it, and its decoding |
| `chosenCandidate`, `candidates` | menu bookkeeping (only permitted candidates are listed) |
| `market` | with `[market]`: `source`, `pool`, `base`, `quote`, `anchorBlock`, `price`, and `history` (`blocksAgo`, `block`, `hoursAgo`, `price`, `changeToNowPct`); otherwise null |
| `usage` | the API's `usage` object from the disclosed response (`input_tokens`, `output_tokens`, ...); null if the response has none |
| `portfolioBefore`, `portfolioAfter`, `modelReply`, `createdAt` | inputs and effect |
| `trace` | trace v1 only: `planHash`, `blockNumber`, `traceHead`, `memRootPrev`, `memoryWritten`, `newMemory`, `memRootNew`, the outcome's `inputCommitment`, and the bundle file (`trace-bundle.json`) |

The attester should rely only on the presentation (and the AID); the manifest
is a convenience index.

## Known residual (spec item 10)

Not fixed here, and worth stating plainly:

- **The host can preview outcomes.** Nothing stops the operator from calling
  the model API directly, without the notary, with the same prompt, seeing
  what the model would decide, and then choosing whether to run the proven
  slot at all (or to leave the slot empty). One-outcome-per-slot stops
  rerunning a *proven* slot until it is favourable; it does not stop this.
- **The menu, the prices and the portfolio are host-supplied text.** The
  `CANDIDATE` lines, the price data and the balances in the prompt are
  written by the agent host. The presentation proves the model saw them and
  chose from them, not that they are true or complete; a host can offer a
  biased menu or skewed prices. Only a tool proof (TEE proxy or TLSNotary for
  the data source) that the attester checks would bind them.
- **`[market]` does not change that.** An honest agent reads the price from the
  pool, but the host still writes it into the prompt, and the host chooses the
  RPC endpoint. The presentation does not prove the price. The table names the
  block, so a verifier with an archive node can recompute every price, but the
  attester does not do this today.
- **The price source.** `minOut` is computed from prices the host supplies
  (configured fallbacks, a price tool or the `[market]` pool read), unless a
  tool proof that the
  attester checks binds them. With `actions.swapPolicy` the token set, the
  size and the slippage are bounded, but a host who skews the price can still
  push `minOut` below a fair quote. The on-chain bound `minOut >=
  oracleQuote * (1 - maxSlippageBps)` limits that loss to the slippage
  allowance against the oracle, so the remaining trust gap is the oracle's,
  not the host's.
- **Temperature 0 is not determinism.** It lowers the variance between reruns,
  but API providers do not guarantee identical outputs for identical requests
  at temperature 0 (batching, hardware and model updates), so the residual
  above stays a real choice for the host.

Research direction: an AID-pinned prompt template, proven tool inputs from
which the attester recomputes the menu itself, and an attester- or
notary-issued per-slot ticket bound into the session so that only one model
call per slot can be proven at all.

## Session label v1.1 (notary and prover side)

"First started session counts": a notary run with `notary --session-log <PATH>
--session-rpc <URL> --tls-cert <PEM> --tls-key <PEM> --allow-accounts <FILE>`
admits at most one MPC-TLS session per `(chainId, account, slot)`, only for
the account's host, and only for its current slot. In M1 it serves only the
accounts its operator lists (`--allow-accounts`, `--allow-account`; see
"Accounts served (M1)" below): any other account is refused first, before
the checks below.

**TLS to the notary is required.** Over plaintext an on-path attacker can
forward the host's signed SessionRequest to the notary first, run its own
session under the host's label, burn the slot and get the host slashed. So
the notary refuses `--session-log` without `--tls-cert/--tls-key` unless
`--allow-plaintext-sessions` (local tests only; it logs a loud warning), and
the prover (`--guard-session`) and the agent (`session_label = true`) refuse
notary mode `remote_non_tls` unless `--allow-plaintext-notary` (each has its
own flag of that name, deliberately without an environment variable, and
independent of `--insecure-test-notary`). The prover
trusts the Mozilla roots plus the CAs in `TLSN_EXTRA_ROOT_CA` for the notary
connection (a throw-away CA in tests and the GUARD demo).

Before the `tlsn` session the prover sends, on the same stream,
`b"GRD1" || u32_be(len) || {"chainId","account","slot","host","expiry","signature"}`:
the host's EIP-712 `SessionRequest(uint256 chainId,address account,uint64
slot,address host,uint64 expiry)` (domain `GUARD SessionLog` / `1` / chainId).
The notary refuses unless
1. the chainId is the one behind `--session-rpc` (read once at start);
2. `now <= expiry <= now + 300` and the signature recovers to `host` (low-s);
3. the label was not started yet;
4. by `eth_call` on the account, first `sessionPolicy()`: `.sessionNotary` is
   the notary's own address and `.sessionHost == host`; only then `paused()
   == false` and `slot == nextSlot()` (no lookahead: a start can only be
   taken for the current slot). One admission reads `eth_blockNumber` once
   and makes every `eth_call` at that block.

Anyone can sign a SessionRequest with a key of their own, so the signature
check alone does not stop strangers from making the notary read the chain:
a wrong host is refused after `sessionPolicy()` alone; the policy (and "not a
GuardAccount") is cached per account for `--session-policy-ttl-ms` (default
3000; a root that replaces its sessionHost sees the old one admitted for up
to that long); and all admission RPC shares one semaphore (16 in flight; a
request that waits more than 5 s is refused "notary busy", consuming
nothing). Only then does it check-and-insert the label (one admission at a
time), take `startedAt` from the clock under that lock, append it to the
log, fsync, and reply with `startedAt` and its EIP-712 `SessionStart(uint256
chainId,address account,uint64 slot,address host,uint64 startedAt)` signature
(attestation key). Refusals (bad signature, expired, wrong host or notary,
paused, slot != nextSlot, already started, RPC unreachable) write nothing and
never consume the slot; they only bump an in-memory counter (`/stats`). Only
reading the preamble is under the 10 s timeout. The attestation carries one
notary-added extension (v1.1: `guard.session.v1`; since v1.2
`guard.session.v2`, see below); prover-requested extensions stay rejected
(tlsn's default extension validator; tested).

**The session log is safety-critical state.** It is the only thing that stops
a second session for a slot. One notary process per log (it takes an
exclusive `flock` and fails fast if another process holds it); never restore
an older copy or run two notaries with the same key on different logs (that
is equivocation, provable against the notary: two attestations or
SessionStarts for one label). A failed append is cut back to the previous
length; after an fsync failure the notary refuses every admission until it is
restarted. On reload only newline-terminated lines count (an unterminated
tail was never acknowledged and is dropped), and every start's signature must
recover to this notary's address (a log of another key, or an edited line,
and the notary refuses to start). Readers (the admission pre-check, the feed)
use an in-memory index behind an `RwLock` and never wait for an admission's
fsync.

**Public feed.** With `--session-feed <addr:port>` the notary serves
`GET /sessions?chainId=..&account=0x..[&fromSlot=N][&limit=L]` (newest last,
at most `limit`, default and cap 1000; without `fromSlot` the NEWEST `limit`
starts, which is what a watcher wants first; with `fromSlot` the oldest
`limit` starts with slot >= fromSlot: page forward with `fromSlot` = last
slot + 1),
`GET /sessions/<chainId>/<account>/<slot>` (one start or 404) and
`GET /stats`; at most 64 feed requests are served at once (more get 503). A host that starts a session and withholds the outcome can
be reported (`reportAbort(slot, startedAt, signature)`) by anyone **only
because the notary publishes the start on this feed**: the SessionStart is
otherwise known to the host alone. Watchers poll the feed; an attester or
user relying on "withholding is reportable" relies on the notary running the
feed.

**Limit (M1, audit N8-2): a few addresses can keep watchers off the feed.**
The feeds hold at most `--feed-max-connections` connections (default 128),
`--feed-max-connections-per-ip` per address (default 8), and a feed
connection may stay open up to 60 s. So 16 addresses (17 in the audit's
run), each holding 8 sockets and reopening them as they are closed, fill
the feed: in the audit's run watchers read it 0 of 55 times. IPv6 addresses
are counted one by one, not per /64, so one IPv6 host can do it alone.
Hosts are not affected (the notary's own port has separate places), but a
watcher that cannot fetch a slot's signed start cannot report a withheld
outcome, and a withholding host gains from it. Do not rely on the
notary's public feed port alone. **Run a mirror of the feed:**

- Operator-run (recommended for any deployment that relies on
  `reportAbort`): bind the feed to a private address only
  (`--session-feed 127.0.0.1:7050`), so strangers cannot reach the
  notary's feed at all, and put a caching HTTP mirror (a reverse proxy such
  as nginx or Caddy, or a CDN) in front of it on the public address. The
  mirror then is the feed's only client from one address, so raise
  `--feed-max-connections-per-ip` to `--feed-max-connections` (or keep the
  mirror's upstream pool at 8 or fewer). Serve the same paths
  (`/sessions`, `/sessions/<chainId>/<account>/<slot>`, `/stats`) so
  watchers and the agent's `session_feed` can point at it unchanged. A start
  never changes once it is on the feed: cache a 200 of
  `/sessions/<chainId>/<account>/<slot>` for long, a 404 for a few seconds
  only. Give the mirror its own connection and rate limits; it can scale
  out, the notary need not.
- Watcher-side: a watcher can keep its own copy, polling
  `GET /sessions?chainId=..&account=0x..&fromSlot=N` (page forward with
  `fromSlot` = last slot + 1) every few seconds whenever it gets in, and
  keep every start it sees. Each start carries the notary's signature, so a
  copy from any source is as good as the notary's for `reportAbort`;
  watchers may share their copies. This narrows the hole (a watcher needs
  one read during the slot's grace) but does not close it against a
  blockade that never stops; the operator's mirror does.

Fixing it in the notary (separate places per feed, IPv6 counted per /64, a
built-in mirror) is M2 work.

- `ai-passport prove --guard-session <chainId>:<account>:<slot>` signs the
  request with the host key in `$GUARD_HOST_KEY` (`--guard-host-key-env` to
  name another variable) and sends the preamble (an error with the ephemeral
  notary; the reply wait is bounded to 30 s). The signed `SessionStart` is
  written (fsync'ed) to `<proofs_dir>/session-start-<chainId>-<account>-<slot>.json`
  as soon as the notary admits the session, before the MPC, so it survives a
  run that dies; an existing file of that name is moved aside, never
  overwritten; if that save fails the run warns and goes on (the session is
  admitted, the slot burnt either way; the start is on the feed). After
  notarisation the CLI checks that the attestation carries exactly that label
  and that the SessionStart signer is the attestation's notary key. Notary
  mode must be `remote` (TLS); `--allow-plaintext-notary` (no environment
  variable) allows `remote_non_tls` for local tests (the CLI's flag; the
  agent has its own of the same name, below).
- The agent's GUARD mode sends its label with `[notary] session_label = true`
  or `--notary-session-label` (opt-in: a notary without `--session-log` does
  not understand the preamble). The host key comes from the environment
  variable named by `[guard] host_key_env` (default `GUARD_HOST_KEY`). With
  `rpc_url`, the agent refuses to start if the key that delivers the slots'
  evidence has code (`eth_getCode` not empty: a smart wallet, a contract or
  an EIP-7702 delegated key): the account excuses a failed delivery only
  when a plain key sends it as the transaction itself, and reverts it
  otherwise (`DeliveryNotDirect`; audit V7-6). That key is `[guard]
  delivery_address` if set, else the sessionHost key's address. It
  checks the `SessionStart` against the presentation (label, host, startedAt,
  signer = notary key) and writes it to `manifest.sessionStart` (`chainId`,
  `account`, `slot`, `host`, `startedAt`, `signature`, `notary`) for a
  watcher's `reportAbort`. `--force` moves an earlier slot directory aside
  (`slot-N.replaced-<ns>`) instead of deleting it. With `[notary]
  session_feed = "<feed base URL>"` (or `--notary-session-feed`), after a run
  that fails without a definite refusal (a dropped connection or timeout
  around the GRD1 reply, or a failure after admission) the agent asks the
  feed whether the slot was started, checks the start (label, host, signer in
  `aid.notaryKeys`, client random) and saves it in the slot directory; it
  also fetches it there when the prover could not save it. A refusal "slot
  already started" is also looked up (the start may be the agent's own, from
  a run whose reply was lost). "Not on the feed" right after a failure is
  tentative: the notary never inserts later than 20 s after reading the
  preamble (it refuses "notary admission too slow, retry" instead), so the
  agent re-polls once 30 s later (the prover's reply timeout) and only then
  reports "not started".
- Plaintext: the agent refuses `session_label` over `remote_non_tls` unless
  `--allow-plaintext-notary` is given (local tests only; deliberately no
  environment variable or config key, and independent of
  `--insecure-test-notary`, which only accepts the public test key).
- **Honest failures after admission are slashable.** Once admitted, a session
  that fails (model server down, MPC error, crash) cannot be retried: the
  slot is burnt and its start is reportable after `abortGrace` like a
  withheld one, and the host bond is slashed. The operator keeps the
  SessionStart (slot directory or feed) and asks the account's root to call
  `skipSlots` before the grace runs out; the rule prices honest failures too.
- Adversarial testing only: `GUARD_SESSION_LABEL_OVERRIDE=<chainId>:<account>:<slot>`
  together with `--insecure-test-notary` (ignored otherwise) makes the agent
  ask the notary for that label instead of its own (what a host with a
  patched agent could do). Since v1.1 the notary refuses labels that are not
  the account's next slot or not the host's account; if one gets through, the
  agent records the mismatch as a problem and an attester refuses the
  presentation.
- This does not remove the preview residual above (a direct, un-notarised
  model call is still possible); it stops a host from starting several
  notarised sessions for a slot and keeping the one it likes, and makes an
  abandoned started slot provable.
- **Notary DoS bounds.** Policy reads (anyone can cause one with a key of
  their own) and slot-state reads (only a request signed by the account's
  sessionHost gets there) have separate permit pools of 16, each waited on
  for at most 5 s ("notary busy, retry"); strangers flooding policy reads do
  not delay a host whose policy is cached. Each peer IP may have at most
  `--session-peer-inflight` (default 4) admissions past the in-memory checks.
  This cap is keyed on the TCP source address only: behind a reverse proxy or
  load balancer every client shares the proxy's address (raise the cap, or
  terminate TCP at the notary), and on IPv6 a single client can rotate
  through its /64 to get a fresh cap per address. It limits accidental
  overload, not a determined attacker; the global bounds are the RPC pools
  above and the connection cap below.
- **Accounts served (M1).** The notary serves only the GuardAccounts its
  operator lists: `--allow-accounts FILE` (one `chainId:0xaccount` per line,
  `#` comments) and/or repeated `--allow-account chainId:0xaccount`. Each
  entry may name its host's address: `chainId:0xaccount host=IP` in the file
  (`host=` may repeat) or `chainId:0xaccount@IP` in either place; for
  example `31337:0x00000000000000000000000000000000000A11CE host=203.0.113.7`.
  **List the host's address whenever it is known** (audit N7-A and the
  restart finding): a listed address is the account's home from start, also
  right after a restart, and no request, replayed or not, adds or replaces
  one; the account's reserved and waiting places go only to connections from
  it, and a new slot (`GRD1`) from any other address is refused before
  admission ("accepted only from the host address its operator listed"; a
  later step from elsewhere is served on the shared part only). An entry
  without an address works as before: the address is learned from the host's
  verified requests, forgotten on restart, and whoever replays a host's signed
  request from two other addresses can make the notary forget the real one.
  A GUARD
  request (`GRD1` or `GRD5`) for any other account is refused ("is not served
  by this notary") before it is admitted, logged or given a reserved
  connection, also when it is well signed; it is not counted in the feed's
  `/stats` `refused`. An empty or missing list refuses every account (the
  notary logs a warning at start). `--open-to-all-accounts-insecure` serves
  every account, for demos and tests only: unlisted accounts then share the
  shared part and have no reserve. A notary open to everyone that still
  keeps strangers from shutting out a running slot's next step is M2 work:
  four designs of an open reserve each opened a new attack (audit rechecks
  R4, 3 and 4: F1 to F4).
- **Connections.** The accept loop never exits on a client's account: accept
  errors (e.g. EMFILE when out of file descriptors) are logged and retried
  after 100 ms, a failed `set_nodelay` is only logged. The shared part holds
  `--max-connections` (default 256) connections, at most
  `--max-connections-per-ip` (default 32) per peer IP; one accepted past that
  is closed immediately, unless it comes from an address a listed account's
  host used last (below). The TLS handshake and the GUARD preamble read each
  have `--handshake-timeout-ms` (default 10 s), so idle connections are
  dropped and free their place. Each listed account has 2 reserved
  connections (a step and one retry or replacement), sized from the list at
  start. A connection takes one only when its request is verified as signed
  by the account's session host (a `GRD1` against `sessionPolicy()` read
  from chain through the admission's own policy read: the same cache, RPC
  pool and per-peer cap, audit N7-C; a `GRD5` against the host of the
  slot's logged start), before the request is admitted; it keeps it until it
  ends, and nothing replaces or closes it (F4: an admitted step always gets
  its reply). A request carrying a listed account's label under another key
  is never verified, so it never touches that account's reserve (the
  admission refuses it; F1), and one account's reserve is never another's
  (F2, F3). While the shared part (or the address's share of it) is full, a
  connection from one of the last 2 addresses the account's verified host
  used takes one of the account's 2 waiting places; it must identify as a
  listed account's host and move to that account's reserve, or it is
  refused before admission ("retry"). Sockets that never identify hold the
  shared part or a waiting place until their handshake timeout, never a
  reserved connection. A verified new slot (`GRD1`) of a listed account
  whose 2 reserved connections are both held (hung sessions of earlier
  slots, up to `--session-timeout-secs`) is refused before admission ("both
  of its reserved connections are held"; nothing logged, retry), so no slot
  starts that could not take its next step (audit N7-D). With a listed host
  address (above) only that address is a home. Both checks (the listed
  address and the full reserve) need no chain read and run before the
  `sessionPolicy()` read that verifies a `GRD1`; if that read fails (an RPC
  error, the policy pool busy, or too many admissions in progress from the
  peer's own address, which a stranger controls), the request is refused
  ("could not be read from chain ...; retry"; nothing logged) instead of
  going on to the shared part, where those checks were skipped before
  (audit N8-1). Remaining limits (M1): a host
  whose IP changes has no waiting place at the new address until one of its
  requests is verified there on the shared part (with a listed address: until
  the operator updates the list and restarts); without a listed address a
  notary restart forgets the hosts' addresses;
  a neighbour on the host's own address (a NAT, a proxy), or the host's own
  stuck connections, can hold its 2 waiting places while the shared part is
  full, and listed accounts behind one address share theirs; a listed
  account can use the shared part like anyone, so the operator vets the
  list. The prover retries a
  step whose connection fails before
  the notary answers (4 attempts, 1/2/4 s apart); nothing was consumed.
  The HTTP feeds (`--session-feed`, `--receipt-feed`) have connection places
  of their own (audit N7-B: before, 1,074 idle feed sockets used up the
  notary's 1,024 descriptors and hosts got no answer): at most
  `--feed-max-connections` (default 128) for both feeds together and
  `--feed-max-connections-per-ip` (default 8) per peer IP; one past that is
  closed at once. A feed connection is closed after 15 s without traffic
  and after 60 s in all. These places can be filled by about 16 addresses, which
  keeps watchers off the feed (audit N8-2): see "Limit (M1)" under
  "Public feed" above, and run a mirror. At start the notary checks that its descriptor
  limit holds `--max-connections`, 4 per listed account (reserved and
  waiting), the feeds' cap and 128 of its own; it raises the soft limit up
  to the hard one if needed, and refuses to start if the hard limit is too
  low.
  An admitted session that takes longer than `--session-timeout-secs`
  (default 900) fails and frees its connection. A session also fails, and
  frees its connection, as soon as the prover's connection is lost. Either
  way the slot stays spent.
  Only an empty `0x` result or a revert of `sessionPolicy()` means "not a
  GuardAccount" (cached); malformed data and other RPC errors are refused
  and not cached.
- **Streams.** A session accepts at most `--max-streams` (default 3072,
  512 to 4096) live streams; one more ends it. The prover does not wait for
  the notary while it proves, so a notary under load holds up to about 2350
  streams at once, for any transcript size. Each stream can buffer 256 KiB.
- **Stale-cache stranding.** The policy cache (`--session-policy-ttl-ms`,
  default 3 s) can strand an account for up to that long: after the root
  replaces its sessionHost the OLD host is still admitted and the NEW one
  refused; an account that just named this notary (or was just deployed) is
  refused. Refusals consume nothing; retry after the TTL. A root rotating a
  compromised host key should pause the account first (`paused()` is read
  live, never cached).
- Tests: `cargo test -p ai-passport session_label -- --nocapture` (spec v1.1
  and v1.2 test vectors, refusal paths, 50 concurrent admissions, restart, failed
  appends, timeout scope, admission deadline, RPC pools, per-peer cap), `cargo test -p ai-passport
  prover_requested_extensions_are_rejected`, `cargo test -p notary --test
  session_log -- --nocapture` (real binary with a mock JSON-RPC chain: feed,
  flock, refusals, latency; eth_call latency against anvil when installed),
  `scripts/e2e-session-label.sh` (anvil + full notarisations, GUARD agent,
  timings). The reserve: `cargo test -p notary` (`doors` unit tests, and in
  `session_log` the allow-list, F1 to F4 and flood tests).

## Session label v1.2: drand and the notary's entropy in the TLS handshake

The freshness anchor is drand, not a block hash, and the randomness goes into
the TLS handshake through the notary's participation (not the prompt, not a
header). drand "quicknet" (`bls-unchained-g1-rfc9380`: BLS signature on G1,
public key on G2, message sha256(u64_be(round)); a round is public at
`genesis_time + (round - 1) * period`) is verified with `drand-verify`; a real
quicknet round (123, from that crate's test vectors) is pinned in a test.

- **Admission.** After the v1.1 checks the notary takes the latest drand round
  R (`--drand-url`, every round BLS-verified against `--drand-chain`, cached
  until the next round is due, refused when older than `--drand-max-age-secs`,
  default 2 drand periods from the chain info, i.e. 6 s on quicknet) and a
  fresh 32-byte nonce N from its CSPRNG. Under the log lock
  it takes `startedAt` and derives

      client_random = sha256("GUARD-TLS-CR-v1" || u64_be(R) || sig_R (48 B) || N ||
                             abi.encode(chainId, account, slot, host, startedAt))

  and writes `drandRound`, `drandSignature`, `nonce`, `clientRandom` into the
  same fsync'ed start line, the feed and the GRD1 reply, all BEFORE the
  handshake: the notary commits to the request and its entropy on a public
  bulletin board. A drand failure refuses ("notary cannot read the drand
  beacon, retry") without consuming the slot. On reload every line's client
  random must re-derive. The on-chain `SessionStart` is unchanged (contracts
  need no change).
- **Handshake.** The prover sends exactly that value as its ClientHello random
  (it re-derives it first); the notary, as the MPC-TLS follower, refuses any
  other ("client random mismatch"). This needs a small patch of tlsn
  v0.1.0-beta.1, vendored in `vendor/` (see `vendor/README-GUARD-PATCH.md`).
  The ECDHE key shares stay secret and random. In TLS 1.2 the server signs
  client_random in ServerKeyExchange, and the presentation's server identity
  proof (`CertBindingV1_2`) is checked by stock tlsn-attestation: anyone can
  recompute client_random and learn that the connection began after drand
  round R was published, without trusting the notary's clock.
- **Attestation.** `guard.session.v2` = `abi.encode(uint256 chainId, address
  account, uint64 slot, address host, uint64 startedAt, uint64 finishedAt,
  uint64 drandRound, bytes32 nonce, bytes drandSignature)`, `finishedAt` = the
  notary's clock when the MPC-TLS session closed (after verify).
- **Prover / agent.** `ai-passport prove --guard-session ... [--guard-drand-chain
  <info.json>]`; the agent's `[notary] drand_chain = "<info.json>"` or
  `--drand-chain`. The agent checks the presentation as the attester will
  (exactly one v2 extension equal to the SessionStart; the handshake's client
  random equals the derivation; startedAt <= connection time <= finishedAt;
  with a drand chain also the round's signature, roundTime(R) <= connection
  time and finishedAt - roundTime(R) <= 60 s) and records `drandRound`,
  `drandSignature`, `nonce`, `clientRandom`, `finishedAt`, `roundTime` and
  `drandChain` in `manifest.sessionStart`.
- **Time budget.** The attesters refuse a session whose `finishedAt -
  roundTime(R)` exceeds their `--max-session-age` (default 60 s), and an
  admitted session has burnt its slot whatever happens next, so a session that
  runs out of time leaves the host slashable. The budget is

      round age at admission (<= --drand-max-age-secs, default 2 periods = 6 s)
        + session time (admission to finishedAt)  <=  --max-session-age (60 s)

  The prover (`--guard-max-session-age`, `--guard-expected-session-secs`) and
  the agent (`--max-session-age` / `[notary] max_session_age_secs`,
  `--expected-session-secs` / `[notary] expected_session_secs`, env
  `GUARD_EXPECTED_SESSION_SECS`; defaults 60 s and 20 s) refuse to request a
  slot when 2 periods + the expected session time exceed the max-session-age
  they are configured with (the agent already at startup), and warn after
  admission when the actual round age leaves less than the estimate. Set the
  max-session-age to what the attesters use. The notary reports its actual
  round-age bound as `drandMaxAgeSecs` on the feed's `/stats`; with
  `--notary-session-feed` the agent checks the budget against it at startup
  (an operator who raised `--drand-max-age-secs` is caught there; the
  standalone prover assumes the 2-period default). The notary re-checks the
  round age under the log lock with the clock that takes `startedAt`, so an
  admission that is slow after fetching the round is refused ("notary
  admission too slow, retry", nothing consumed) rather than admitted on a
  round older than `--drand-max-age-secs`.

  **The session time includes the model's response time.** `finishedAt` is
  taken when the MPC-TLS session closes, i.e. after the model has answered,
  and nothing (neither the prover nor the agent) cuts the HTTP exchange off
  at the remaining max-session-age. A slow model (long generation, queueing,
  a retry inside the exchange) burns the slot and gets the session refused by
  the attesters just like a slow link. Size `--expected-session-secs` for the
  slowest model response you accept (plus the MPC-TLS overhead), and cap the
  response length (`aid.model.maxTokens`) accordingly.
- **Known limitation: the notary must be co-located with the prover (same
  region).** One MPC-TLS session moves about 347 MB from prover to notary; in
  the cloud smoke test an honest session over a cross-continent link took about
  64-65 s, past the 60 s default, so it would burn the slot and then be
  refused. Cross-continent operation is not supported with the default
  `--max-session-age`; the prover's budget check refuses to request a slot
  when its estimate says so.
- **Local beacon.** The real quicknet (`https://api.drand.sh/52db9ba7...`) is
  the production `--drand-url`. Offline demos run `drand-local` (same scheme,
  same HTTP API `/info`, `/public/latest`, `/public/{round}`) with a TEST key:
  `drand-local --listen 127.0.0.1:8081 --period 3 --write-info drand-info.json`,
  then `notary ... --drand-url http://127.0.0.1:8081 --drand-chain drand-info.json
  --allow-test-beacon`. Anyone who knows the test key can forge its rounds, so
  every party here refuses a chain keyed by the default test key (seed
  `0x44..44`) unless explicitly allowed: the notary (`--allow-test-beacon`,
  at startup), the prover (`--guard-drand-chain` needs
  `--guard-allow-test-beacon`, checked before the slot is requested) and the
  agent (`--drand-chain` / `[notary] drand_chain` needs `--allow-test-beacon`
  / `[notary] allow_test_beacon = true`, checked at startup and again when it
  checks each presentation). The guard repo's attester has its own
  `--allow-test-beacon`. Without `--drand-chain` the notary trusts whatever
  `<url>/info` serves and warns loudly at startup.
- **Proxy-TLS.** The vendored patch fixes the client random only in MPC-TLS;
  `commit_with_client_random` / `accept_with_client_random` return an error
  for a proxy-TLS config instead of running without the check.
- **Deterministic local tools (design note).** Local tools may use only
  `seed = sha256("GUARD-TOOL-SEED-v1" || client_random)` as randomness, so
  their execution is reproducible from the presentation; the AID can require
  it. With a witness quorum (v1.3, below) the seed is v2 and the manifest
  carries it as `sessionStart.toolSeed`.
- **Remaining trust.** A notary colluding with the host can admit twice,
  choose its nonce, or lie about `finishedAt`; a notary that withholds is a
  liveness failure, not a safety one. drand bounds the start from below
  publicly; `finishedAt` is the notary's word.
- Shared test vectors (client random derivation, v2 extension, local beacon
  chain and round) are pinned in `cli/src/tlsn/session_label.rs`
  (`v1_2_test_vectors`) and `cli/src/tlsn/session_label/drand.rs`.

## Session label v1.3: witness coalition

Spec: guard `docs/session-witness-spec.md`. For an account whose
`witnessPolicy()` names witnesses and a threshold `k > 0` (`2k > n`, `n <= 8`):

- **`guard-witness`** (`notary/src/bin/guard-witness.rs`): `--listen`
  (default `127.0.0.1:7060`), `--key <hex | @file>`, `--log <jsonl>`,
  `--rpc`, `--drand-chain`, `--allow-test-beacon`, `--max-round-age-secs`,
  `--peer-rate` (requests/s per peer IP, default 20), `--notary <addr>`
  (repeatable: the notaries it serves; any other key is refused right after
  the ECDSA recovery, before any RPC; required unless `--any-notary`, which is
  for testing or an open witness service only: there anyone can sign as a
  notary, so served accounts can churn the policy cache).
  `POST /v1/witness` with `{request, notary, startedAt, drandRound,
  drandSignature, nonce, notarySignature}` counts the request for its label
  and returns a signed `SessionWitness` ack (`count` = requests counted for
  the label; `share` = its per-label entropy) after checking the notary's
  EIP-712 `WitnessRequest` signature (only the account's notary can make a
  witness count; ECDSA, i.e. EOA notaries), the host's signature,
  `|now - startedAt| <= 15 s`, the drand round, and on chain the account's
  `sessionPolicy()`, `witnessPolicy()`, `paused()` and `nextSlot()`.
  Refusals are not counted; an identical notary-signed request (a retry or
  a replay) is answered with the same ack, from the log; at most 16 counts
  per label. A request whose notary or host is not the account's (per a
  3 s policy cache) is refused before the drand check, the live reads and
  the 64 request slots; accounts that list this witness (or that it has
  counted for) are cached apart, never evicted by other accounts; busy
  policy-read and request slots are waited for up to 500 ms; the per-IP
  table evicts the least recently seen IP when full (O(log n)). Acks on the
  feeds carry the notary's `requestSignature` once the request is older
  than `max(startedAt, witnessedAt) + 30 s` (2 x the skew; withheld before,
  so a failed attempt's request cannot be replayed to witnesses the notary
  missed, even one whose clock lags by 15 s), so a recount is provably the notary's
  (`reportWitnessRecount`). Feeds: `GET /v1/witness/<chainId>/<account>/<slot>`,
  `GET /v1/witness?chainId=..&account=..[&limit=..]`, `GET /v1/stats`.
- **Notary**: `--witness 0xADDR=URL` (repeatable), `--witness-timeout-ms`
  (3000). It reads `witnessPolicy()` at each admission's block (not from
  the `sessionPolicy()` cache), takes each attempt's `startedAt` as
  `max(clock, the label's last attempt + 1)` and logs it (`attempt` line,
  fsync'ed) before signing the witness request, so its attempts for a slot
  never go back in time (one process per notary key), signs each witness
  request,
  reserves the label (a concurrent request is refused `slot already started
  (admission in progress)`), asks all of the set's witnesses in parallel and
  admits only with `k` acks of `count == 1` for this request; otherwise it
  refuses `no witness quorum: ...` and writes nothing. It signs a
  `SessionStartV3` over the acks' digest; log, feed and GRD1 reply carry
  `witnesses`, `witnessDigest`, `signatureV3` (reply limit 16 KiB).
  `--insecure-skip-witness-quorum` (hidden; demos only) signs V3 starts
  without asking anyone, as a misbehaving notary would.
- **Prover and agent** check the notary's V3 signature, every ack and the
  digest (`SessionStart::checked_witnesses`), save them in
  `session-start-*.json` (what the attester takes as `--session-start`) and
  in `manifest.sessionStart.witnessed`, and derive the tool seed v2:
  `sha256("GUARD-TOOL-SEED-v2" || drandSignature || nonce || shares)`.
- Limits: witnesses bound signed starts per slot, not MPC-TLS sessions: a
  notary colluding with the host can run several sessions under one
  witnessed start and let the host pick (spec sections 1 and 9). The tool
  seed is unpredictable but not unbiasable (shares are not a VRF; spec
  section 7).
- Vectors: `cli/src/tlsn/session_label/witness.rs` (`v1_3_test_vectors`),
  shared with the guard contracts and attester. Integration test with three
  real witnesses: `notary/tests/session_log.rs` (`witness_quorum_admission`).

## Trace v1: tool proofs, trace chaining and memory

With a `trace` section in the AID (guard `docs/TRACE.md`) each slot runs a
fixed tool plan instead of host-supplied data: `chain.read` steps are
`eth_call`s at the pinned block (re-checked by the `TraceVerifier` at
execution), `oracle` steps are k-of-n witness-signed values (`guard-witness`
`POST /observe`, median), and the agent's memory is read from its on-chain
root and written by the model's guard block (`"memory": "..."`). The
GUARD-CONTEXT `inputCommitment=` then carries the trace head, the user message
carries a rendered `GUARD-TRACE` block, and `slot-<n>/trace-bundle.json` holds
what attesters cannot derive. Flags: `--trace-verifier`, `--observe-witness`
(repeatable), `--print-plan`. See [guard-trace.md](guard-trace.md).

## Committed sessions (any TLSNotary notary)

`[guard] sessions = "committed"` runs a slot with a notary that has no GUARD
code: no client random, no extensions, no session log. The byte formats are
section 3 of guard `docs/SESSIONS.md`. The AID must be a `guard-aid/1.2`, which
is a 1.1 plus the rules of the commitments (section 2 there):

```json
"commitment": { "type": "ethereum", "every": "step", "random": "beacon", "firstStepSecs": 120, "stepSecs": 90 }
```

`every` is `step`, or `run` (see the end of this section). `random` is the source of the random value: `beacon` or `blockhash` (the block
after the commitment) or `drand`. If the `Committed` event names another one,
the agent stops before it sends the request.

With `step`, for every notarised step (model call or fetch) the prover

1. sets up the MPC session with the notary, and picks the first L1 slot, with
   start time `T`, that is at least `connect_lead_secs` ahead. If the next block
   gives the random value, it skips the last slot of an epoch: the first blocks
   of an epoch are replaced more often;
2. connects to the server at `T - connect_lead_secs`, and reads both randoms
   and the server's ephemeral key from the TLS handshake. No application byte
   can leave before that. With `beacon` and `blockhash` it then sends the hold
   request, a token count or `HEAD /`, so that the server keeps the connection.
   Its reply is read, and checked, only when the connection is over;
3. sends `commit(account, step, c, T)` to the `SessionLog` with the operator's
   key. It counts only in the block with timestamp `T`;
4. waits for the random value. `drand`: the round that the `Committed` event
   names, with its signature checked. Else the value of the block after the
   commitment's, `settle_secs` into that block's slot. If the block came later
   than that, one more block must build on it. Both blocks are read again right
   before the request leaves;
5. sends the request with V where such requests hold random text anyway: in
   `metadata.user_id` of a model call, or in a last query parameter `_=V` of a
   fetch.

If the block at `T` lacks the commitment, that is a miss: the connection is
dropped and the step starts over with a new one, as long as the AID's windows
allow it and the duty's deadline leaves 60 s and `zk_proving_secs`. The same
goes for a commitment whose block is replaced before the request leaves. The
request was not sent, so this is safe.
Once a commitment is on chain, its step is never tried on another connection:
a 429, a 5xx, a dropped connection or a failed fetch then ends the slot with an
error, and without a proof.

Each step leaves in the slot directory:

| File | Holds |
|---|---|
| `commitment-<k>.try-<n>.json` | salt, randoms, key and transaction of try `n`, written before the transaction is sent. A later run reads from the chain whether one of them landed |
| `commitment-<k>.json` | the evidence for the importer, written before the request is sent: the fields of the commitment, `random`, `randomness`, the transaction, `misses`, `timings` in ms |
| `drand-<k>.json` | with `drand` only: `round` and `sigG1`, the arguments of `DrandBeacon.submit(uint64,bytes)`. The agent does not send it: the round must be on chain before the proof is |

The next commitment comes two or three slots after the last one (one or two
with `drand`), and one more without `beacon_url`; `maxStalenessSecs` and
`maxDecisionAgeSecs` must cover that for `maxSteps` steps. The notary's limit on
received bytes must leave 4 KB for the reply to the hold request. With `drand`
the server waits about 10 s for the request (with a lead of 3 s), without a hold
request; api.anthropic.com gives up after 15 s.

The slot is the account's duty in the provider pool (`dutyOf`); without one the
agent opens nothing. The AID needs a `trace.context` step that reads the
duty's block and time (`clock(address)` of the pool), and the pool's deadline
must be that time plus `maxDecisionAgeSecs`. The files are those of trace v1
or v2, in `slot-<slot>-block-<block>/`, plus `"void"` in `trace-bundle.json`
and `manifest.json`: a whole reply without a valid decision ends the slot with
`"void": true`, no action and exit code 0. So does a valid call that the limits
leave no room to follow (`maxSteps` notarised steps, 16 loop entries, 32 trace
steps). The flag is the agent's reading; the slot program decides.

```bash
# Its own workspace, on TLSNotary's released crates.
(cd stock-notary && cargo build --release)
stock-notary/target/release/stock-notary --listen 127.0.0.1:7048 --signing-key notary.key

# [notary] mode = "remote_non_tls", domain, port, signature = "secp256k1eth"; the operator's key, which needs ether:
GUARD_HOST_KEY=0x... agent --config agent.toml
```

```toml
[guard]                    # besides the keys of a traced slot
sessions = "committed"
pool = "0x..."
session_log = "0x..."
slot_genesis = 1606824023  # mainnet
beacon_url = "http://127.0.0.1:5052"  # random = "beacon"; without it a step waits for one more block
# slot_secs = 12, connect_lead_secs = 3, settle_secs = 4, min_priority_fee_gwei = 2
# event_log = "events.jsonl"  # one JSON line per event, for a live view
# random = "drand":
# drand_url = "https://api.drand.sh"
# drand_chain_hash = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
```

- Give the operator's key to one running agent only, and use it for nothing
  else: another transaction from it can take the commitment's nonce.
- `drand-local`'s test chain is refused without `--allow-test-beacon`.
- `scripts/e2e-committed.sh` runs all of it on anvil and prints the times of
  every commitment; `BENCH=1 REPEAT=4 LEAD=2` only measures,
  `RANDOM_FROM=blockhash` or `drand` takes another random value, and
  `EVERY=run` makes one commitment for a run.

### One commitment for a run

With `"every": "run"` the agent commits to one connection, to the model API,
and makes all model calls of the run on it (section 9 of `docs/SESSIONS.md`).
Only the first one holds V. For a page the agent connects to its server, sends
the commitment `c` to that connection as a token count on the model connection,
and puts a hash of the raw reply into the page's request. A page then takes
under a second instead of three slots.

- `stepSecs` is the longest time from the commitment to the first model reply,
  and from each model reply to the next.
- If the model connection fails, the run has failed. It is never tried again on
  another connection, also not when the server closes it between two calls.
- The room for a run is set up in advance, used or not: about 11 MB of traffic
  between agent and notary for each KB, sent or received. The agent takes what
  the AID's `maxSteps`, `maxTokens` and `maxResultBytes` allow, but no more than
  `[notary] max_sent_kib` and `max_recv_kib` (64 each), and warns if that is
  less. Each model call sends the whole conversation again, so the room for sent
  bytes grows with the square of `maxSteps`. The notary's own limit
  (`stock-notary --max-bytes`, 64 KB each way) must be as high.
- The notary's session is as long as the run (`stock-notary` allows 600 s).

The slot directory has `commitment-0.json`, `run.presentation.tlsn` with the
whole model connection (only the API key is hidden, in each request), and for
the page at notary step `n` the usual two presentations and `page-<n>.json`: its
salt, randoms, key, commitment, the hash of the announcement's reply and the
value in its request. The event log has one more kind, `announce`.

## Running it

Offline, as in `scripts/e2e-local.sh` (mock model server with a throw-away CA,
standalone notary with a fresh key, fixed block with a current timestamp,
explicit `--slot`):

```bash
cargo build --release --bins
# terminal 1: mock model API on https://localhost:3443 (see e2e-local.sh for the CA)
MODEL_SERVER_TLS_CERT=fullchain.pem MODEL_SERVER_TLS_KEY=server.key \
  MODEL_API_PORT=3443 MODEL_API_KEY=dev target/release/model-server
# terminal 2: notary with its own key (prints its compressed pubkey for aid.notaryKeys)
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out notary.key
target/release/notary --signing-key notary.key --listen 127.0.0.1
# terminal 3
export TLSN_EXTRA_ROOT_CA=ca.pem MODEL_API_KEY=dev
target/release/agent --config agent.toml --slot 100   # mode = "guard", notary mode remote_non_tls
# (with session_label = true: notary --tls-cert/--tls-key --session-log ... --drand-url,
#  a drand-local beacon, notary mode remote, [notary] drand_chain)
target/release/ai-passport verify guard-out/slot-100/tls_*.json --expect-key 0x<notary pubkey>
```

Against Anthropic and a local chain (anvil), with a standalone notary:

```bash
target/release/notary --signing-key notary.key --sig-alg secp256k1eth &
export MODEL_API_KEY=sk-ant-...
cp agent/agent.example.toml agent.toml   # edit addresses, aid, rpc_url
target/release/agent --mode guard --rpc-url http://127.0.0.1:8545   # slot = account.nextSlot()
```

The AID must list the notary's compressed public key (printed at startup) in
`notaryKeys`; `agent/guard/aid.example.json` is a template with the
`systemPromptSha256` of `agent/guard/system-prompt.txt`.

### On-chain verification (no attester)

In GUARD mode the prover now commits the attestation body with keccak-256 and
the transcript with SHA-256, so the presentation can be checked by guard's
`TlsnVerifier` inside the slot's transaction (guard `docs/ONCHAIN-TLSN.md`).
The encoder turns a presentation into that contract's calldata:

```bash
target/release/ai-passport encode-onchain \
  --presentation guard-out/slot-0/tls_*.json \
  --session-start guard-out/slot-0/session-start-*.json \
  --block-header $(cast block 25 --raw) --out evidence.json
# evidence.json: {evidence, evidenceBytes, profile{notary, serverKeyX/Y, requestTemplate}, drandRound, ...}
target/release/ai-passport beacon-args --drand-info drand-info.json   # DrandBeacon constructor args
```

`profile` is what the account's root pins with `TlsnVerifier.setProfile` (the
notary, the model server's P-256 key, the request template around the API key
and the user text).

### Network latency between prover and notary

Everything above runs the prover and the notary on one machine, which gives
optimistic numbers: an MPC-TLS session is chatty and moves a few hundred MB
from prover to notary. The guard repository's measurement harness
(`scripts/bench-session.sh`, docs/DEMO.md "Measuring"; removed with the attester on 22 Dec 2026, only
`scripts/netem-proxy.py` is left) put a userspace network
emulator (`scripts/netem-proxy.py`: one-way delay, shared bandwidth cap and
jitter per direction; no root, macOS and Linux) between the agent and the
notary's MPC-TLS port and feed, with profiles `lan` (0.5 ms one way, 1 Gbit/s),
`region` (5 ms, 200 Mbit/s) and `continent` (60 ms, 50 Mbit/s). By hand: run
`python3 -I scripts/netem-proxy.py --profile region --forward
127.0.0.1:17047=127.0.0.1:7047 --forward 127.0.0.1:17050=127.0.0.1:7050` and
point the agent's `[notary] port` and `session_feed` at 17047 / 17050.
