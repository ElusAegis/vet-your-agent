# GUARD trace v1 in the agent

> **Attester removed (22 Dec 2026).** The GUARD repository's `guard-attester` is gone; its SP1 slot proof
> (`ZkSlotVerifier`, guard `docs/ZK-SLOT.md`, `scripts/demo-zk.sh`) is the main check. "Attester" below means a
> Profile A/B validator.

Trace v1 (guard `docs/TRACE.md`) replaces the host-supplied market data of a
GUARD slot by a fixed, hash-chained **tool plan** from the AID, and gives the
agent a **memory** whose root lives on chain. The agent side is
`agent/src/guard/trace.rs`; the witness side of oracle steps is
`cli/src/tlsn/session_label/observe.rs`, served by `guard-witness` at
`POST /observe`.

A slot is traced when the AID has a `trace` section. Without one nothing
changes (same message, same manifest, a `memory` key in the reply is refused).

## Per slot

1. **Pin a block.** The freshness block (RPC `latest`) is the trace block:
   GUARD-CONTEXT `blockNumber` is it, and every read below is made at it.
   Trace mode needs `--rpc-url` (no offline block).
2. **Plan check.** `TraceVerifier.config(account)` must pin the plan hash of
   the AID's section for this account (`--print-plan` prints it), else the
   agent stops before reading anything.
3. **Memory read.** `memoryRoot(account)`; the text comes from the local store
   `<out_dir>/memory/<account>/<root>.txt` (content addressed: a file is used
   only for the root the chain shows), else from the latest
   `MemoryWritten(account, slot, root, bytes)` log up to the pinned block
   (searched from `[guard] trace_logs_from_block`, default 0), which is then
   stored. The root's reset, `TraceVerifier.setMemory(bytes)`, is logged the
   same way (`MemoryWritten` with `slot = type(uint64).max`) and is taken like
   any other write: the latest matching log wins. If neither matches the root
   (e.g. an RPC with incomplete logs or a too late `trace_logs_from_block`),
   the slot fails with an explicit error.
4. **`chain.read` steps.** `eth_call(target, data)` at the pinned block; the
   raw return data is `seen`. The contract re-runs the call at execution and
   compares the checked words within `toleranceBps`.
5. **`oracle` steps.** `POST <url>/observe {"chainId","account","slot","step","name","source","hostSignature"}`
   to every `--observe-witness` URL. `hostSignature` is the account's
   sessionHost key (`[guard] host_key_env`, default the session label's)
   signing the EIP-712 `ObserveRequest(address account,uint64 slot,uint32
   step,bytes32 toolId,bytes32 inputHash)`, domain `{name "GUARD Trace",
   version "1", chainId}`; trace mode with an oracle step needs that key even
   without the session label. An answer is kept if its EIP-712
   `ToolObservation` signature recovers to the claimed witness, the witness is
   in `oracleSet(account)` (read at the pinned block), and
   `notBefore - maxObservationAge <= observedAt <= deadline`. At least `k`
   (the set's threshold) are needed; they are listed by ascending witness and
   the lower median is the step's value.
6. **Head and prompt.** `traceHead = h_n` goes into the GUARD-CONTEXT
   `inputCommitment=` field. The user message is exactly
   `<GUARD-CONTEXT line>\n\n<block>\n\n<rest>` (attesters check this
   placement and that the block occurs once): the rest is the usual slot text and menu
   (the host's own tool data sections are left out: the trace is the data),
   plus a paragraph telling the model it may add `"memory": "<text>"` (at
   most `min(aid maxBytes, verifier maxMemoryBytes)` bytes) to its guard block.

   ```text
   GUARD-TRACE-BEGIN v1
   memory: "slot 3: saw price 2500.120000, did a1"
   step 1 weth_usd_onchain = 2500.000000
   step 2 usdc_balance = 2500.000000
   step 3 eth_usd = 2500.120000
   GUARD-TRACE-END
   ```
7. **Bundle.** `slot-<n>/trace-bundle.json` (TRACE.md section 8: the `seen`
   bytes, the observations, the previous memory text, `traceHead`, the
   rendered block) is written before the model call, next to the manifest.
8. **Reply.** The guard block may carry `memory` (present: written, `""`
   clears; absent: unchanged). The agent computes `memRootNew` and the
   outcome's `inputCommitment = commit(traceHead, memRootNew)` (for an intent
   and for `noAction` alike) and records them in the manifest's `trace`
   object (`traceHead`, `memRootPrev`, `memoryWritten`, `newMemory`,
   `memRootNew`, `inputCommitment`, `planHash`, `blockNumber`, and
   `timingsMs`: `chain` (verifier config, memory, chain reads), `observe`
   (the `/observe` rounds), `modelNotary` (session start, MPC-TLS model
   call, presentation), wall clock). A memory
   longer than the limit is a problem (the slot is rejected).
9. **Memory write.** On an accepted slot the new text is saved in the store
   under its root; it is read back next slot once the outcome has landed and
   `memoryRoot(account)` points at it (and anyone can rebuild it from the
   `MemoryWritten` log).

## AID section

`agent/guard/aid.trace.example.json` (with `agent/guard/system-prompt.trace.txt`)
is the local demo's: MockOracle `priceUsd(WETH)` and MockERC20
`balanceOf(<account>)` reads and one oracle step against `guard-price-stub`,
memory up to 1024 bytes. Replace the placeholder addresses with the deployed
ones (`0x..f1` MockOracle, `0x..c1` USDC, `0x..e1` WETH).

Formats: `uint`, `int` (sets the word's `signedMask` bit), `units(d)`,
`price_sqrtx96(d0,d1)` (token1 per token0, `trunc(w^2 * 10^d0 * 10^6 /
(2^192 * 10^d1))`, exact big-integer arithmetic) and `price_sqrtx96_inv(d0,d1)`
(token0 per token1, `trunc(2^192 * 10^d1 * 10^6 / (w^2 * 10^d0))`; `w = 0` is
an error). Words render in the order listed. Step names are `[A-Za-z0-9_.-]`,
1 to 128 bytes. An oracle step's value is a signed `int256`, so its format is
`uint`, `int` or `units(d)` (the price formats are refused; a negative value
in `uint` is an error, and a negative value whose scaled `S` truncates to 0
renders `0.000000`, no sign).

### A mainnet-fork backtest needs only AID entries

Uniswap v3 `slot0()` and ERC-20 balances, on an anvil fork at a past block:

```json
{"name": "weth_usdt_price", "kind": "chain.read",
 "target": "0x11b815efB8f581194ae79006d24E0d814B7697F6", "data": "0x3850c7bd",
 "toleranceBps": 50, "words": [{"index": 0, "format": "price_sqrtx96(18,6)"}, {"index": 1, "format": "int"}]},
{"name": "usdc_balance", "kind": "chain.read",
 "target": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "data": "0x70a08231<account>",
 "toleranceBps": 0, "words": [{"index": 0, "format": "units(6)"}]}
```

(WETH/USDT 0.05 % pool: WETH is token0, so `price_sqrtx96(18,6)` is USDT per
WETH; word 1 is the tick.) For a pool whose token0 is the stablecoin (USDC/WETH
`0x88e6A0c2...5640`), `price_sqrtx96(6,18)` would give WETH per USDC (about
`0.000400`, too coarse); use `price_sqrtx96_inv(6,18)` for USDC per WETH
(about `2500.000000`).

## Witness `/observe`

```bash
guard-witness --key 0x.. --log w1.log --rpc http://127.0.0.1:8545 --drand-chain drand.json \
  --notary 0x<notary> --observe-allow http://127.0.0.1:7070/
```

- `--observe-allow <prefix>` (repeatable): the only URLs it fetches; nothing by
  default. A prefix not ending in `/` must be followed by `/`, `?`, `#` or the
  end (`https://api.example.org` does not allow `https://api.example.org.evil`).
  Redirects are not followed; bodies over 256 KiB are refused.
- Every request must carry `hostSignature` (above). The witness computes
  `toolId = keccak256(name)` and `inputHash = keccak256(source)` itself,
  recovers the signer and, over `--rpc` at one block, requires it to be the
  account's `sessionPolicy().sessionHost` (so nobody else can spend a step's
  observation first, with a wrong source or too early). `--observe-any-host`
  (TEST ONLY) accepts any signer.
- The number at the JSON pointer is scaled with exact decimal arithmetic on
  its literal text in the response (serde_json `RawValue`; the pointer is
  walked over raw values, duplicate keys: last wins), never through a float:
  `2500.12 * 1e8 = 250012000000`, and a literal with more digits than an f64
  holds keeps them all. Truncated towards zero to `int256`.
- One observation per `(chainId, account, slot, step, toolId, inputHash)`, appended to
  `--observe-log` (default `<log>.observations`, fsync'ed, `flock`ed,
  signature-checked on start) before it is returned; a repeat (any valid
  hostSignature) returns it unchanged, and concurrent requests for one key
  are serialised.
- Unless `--observe-any-slot`, `slot` must be the account's `nextSlot()`.

`guard-price-stub [--listen 127.0.0.1:7070] [--usd 2500.12]` serves
`{"ethereum":{"usd":<price>}}` on any GET path; `POST /set?usd=<p>` changes it.

## Running a traced slot locally

```bash
target/release/guard-price-stub --usd 2500.12 &
# each oracle witness (also the session-label witnesses, or separate ones):
target/release/guard-witness --key $W1 --log w1.log --rpc $RPC --drand-chain drand.json \
  --notary $NOTARY_ADDR --observe-allow http://127.0.0.1:7070/ --listen 127.0.0.1:7061 &
# deploy: TraceVerifier.configure(inner, planHash, maxObservationAge, 1024) and setOracle(witnesses, k)
target/release/agent --config agent.toml --print-plan        # planHash for configure
target/release/agent --config agent.toml --mode guard --rpc-url $RPC \
  --aid agent/guard/aid.trace.example.json --system-prompt agent/guard/system-prompt.trace.txt \
  --trace-verifier $TRACE_VERIFIER \
  --observe-witness http://127.0.0.1:7061 --observe-witness http://127.0.0.1:7062
```

The mock model (`model-server`) reads the block: under `first-candidate` it
takes the first candidate unless the price rose since the price in its memory,
and always writes `"memory": "slot <n>: saw price <p>, did <id|nothing>"`.

## Trace v2

An AID with a `fetch` section runs trace v2 after this prefix: notarised model calls, proven HTTPS fetches
and local `compute` / `zk` tools in a loop, each notarised step admitted per step by the notary (session label
v1.5). See `guard-fetch.md`.

## Open points

- The memory text is rendered inside the block as a JSON string, which does not
  escape `GUARD-TRACE-BEGIN` / `GUARD-TRACE-END`: a memory containing either
  marker would make every later slot fail the "block exactly once" check
  until the root resets it with `setMemory`. The agent treats such a reply as a
  problem (the slot is rejected); attesters do not check it at write time.
