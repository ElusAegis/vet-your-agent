# GUARD trace v2 in the agent: proven fetches, multi-step slots, local tools

> **Attester removed (22 Dec 2026).** The GUARD repository's `guard-attester` is gone; its SP1 slot proof
> (`ZkSlotVerifier`, guard `docs/ZK-SLOT.md`, `scripts/demo-zk.sh`) is the main check. "Attester" below means a
> Profile A/B validator.

Trace v2 (normative spec: guard `docs/FETCH.md`) keeps trace v1's prefix (memory, `chain.read`, `oracle`; see
`guard-trace.md`) and adds a **loop**: the model asks for data, the agent gets it in a provable way, and the
conversation continues until a reply carries the ```` ```guard ```` decision.

```
 prefix (v1) ─ traceHead ─► model ─► fetch ─► model ─► fetch ─► model ─► compute/zk ─► model ─► ```guard + memory
                            s=0      s=1      s=2      s=3      s=4      (no session)  s=5
 every notarised step (model call, fetch) = one MPC-TLS session the notary admits once, in order, for
 (chainId, account, slot, step), chained to the previous step's attestation
```

| Step | How it is proven | Who checks it |
|---|---|---|
| `model` (kind 6) | TLSNotary presentation of the model API call (the whole conversation so far) | GUARD's SP1 slot program (or Profile A/B validators) |
| `fetch` (kind 5) | TLSNotary presentation of `GET <url>` to an allowed host, status line + extracted bytes disclosed | GUARD's SP1 slot program (or Profile A/B validators) |
| `compute` (kind 3) | `eth_call(target, calldata)` at the trace block; the contract re-runs it | `TraceVerifier` |
| `zk` (kind 4) | Noir `sma_v1` proof from `--zk-prover`; `SmaVerifier.verify` on chain | `TraceVerifier` |

`traceRoot` = the hash chain over the prefix and the loop; `inputCommitment = commit(traceRoot, memRootNew)`, so
the outcome commits to every step and to the memory it writes.

## Run it locally

```bash
cargo build --release -p agent -p notary -p model-server -p ai-passport
(cd ../guard && forge build)          # contracts
scripts/e2e-guard-fetch.sh            # NO_ZK=1 without nargo/bb
```

It starts anvil (a stand-in GuardAccount, the guard repo's `TraceVerifier`, `GuardMath` and `SmaVerifier`),
drand-local, a notary with `--session-log` over TLS, the stand-in model server and `guard-price-stub --tls-cert ..`
(the CoinGecko- and Polymarket-shaped HTTPS data source), then runs two slots and checks them:

- slot 100: `model, fetch (price), model, fetch (Polymarket market), model, compute pct_change, model` → buys, writes
  memory; the notary's feed lists steps 1..5 and six attestation hashes;
- the account stores slot 100's memory (`setMemory`, standing in for the outcome landing);
- slot 101: lower price, the market fetch goes to a host the AID does not allow (a `status=error` step with no
  session), `zk sma` with a real Noir proof (verified with `SmaVerifier.verify` on anvil), decision from memory;
- a second run of slot 100 is refused by the notary. (The guard-attester cross-check of both slots was removed with
  the attester on 22 Dec 2026; guard's `scripts/demo-zk.sh` checks such slots with the SP1 slot program.)

By hand, an agent run is the trace v1 command plus the AID's `fetch` section and, for `zk` tools, the prover:

```bash
target/release/guard-price-stub --listen 127.0.0.1:7443 --tls-cert fullchain.pem --tls-key server.key &
TLSN_EXTRA_ROOT_CA=ca.pem target/release/agent --config agent.toml --mode guard --rpc-url $RPC \
  --aid agent/guard/aid.fetch.example.json --system-prompt agent/guard/system-prompt.fetch.txt \
  --trace-verifier $TRACE_VERIFIER --zk-prover ../guard/zk/sma/prove.sh
```

`--fetch-resolve HOST[:PORT]=ADDR:PORT` (repeatable; `[guard] fetch_resolve`) connects a fetch to another address
while TLS still checks the URL's host (tests, local stand-ins). `--zk-prover` (`GUARD_ZK_PROVER`,
`[guard] zk_prover`) is run with `sh -c`.

### Measured (release build, cloud x86 4 vCPU, everything on localhost, e2e script)

| Step | Wall time |
|---|---|
| model call (step 0 or later; 1024-token response capacity, ~2-9 KB conversation) | 2.05-2.27 s |
| fetch (4 KB response capacity, ~300-byte response) | 0.63-0.70 s |
| compute (`eth_call` at the trace block) | 27-36 ms |
| zk `sma_v1` (`prove.sh`: witness + UltraHonk proof) | 0.37-1.0 s |
| whole slot, 7 loop entries (4 model calls, 2 fetches, 1 tool) | 9.9-10.6 s |

In process, debug build (`cli/tests/guard_steps_mpc.rs`): step 0 6.3 s, step 1 7.6 s.

## AID

```json
"tools": [
  {"name": "pct_change", "kind": "compute", "target": "0x<GuardMath>", "signature": "pctChange(int256,int256)",
   "selector": "0x2e405215", "result": "int"},
  {"name": "sma", "kind": "zk", "verifier": "0x<SmaVerifier>", "circuit": "sma_v1"}
],
"fetch": {"allow": ["api.coingecko.com", "gamma-api.polymarket.com"], "methods": ["GET"],
          "maxRequestBytes": 2048, "maxResponseBytes": 16384, "maxResultBytes": 2048,
          "maxFetchesPerSlot": 4, "maxSteps": 8, "extract": ["json", "text"]}
```

- `fetch` present = the slot runs the loop; it needs the `trace` section (and the attester needs at least one
  prefix step). `allow`: exact lower-case hosts, `host:port` for a port other than 443, or `"*"`.
  `"urls": "trace"` limits fetches to URLs that are a string value of the GUARD-TRACE block. `"disclose": "full"`
  shows the whole response and accepts only final, complete answers (200 with a proven length, 404, 410); anything
  else ends the run without an outcome.
  `maxSteps` (1..16) bounds the notarised steps (model calls and fetches); `maxFetchesPerSlot` counts refused
  fetches too. Unknown keys are refused (as the attester does).
- Tools with a `kind` are loop tools (entries without one are v1's descriptive list). `compute`: `target`,
  `signature` (`f(int256,...)` or `f(int256[])`) and its `selector`, optional `result` (`int` default or
  `fixed8`). `zk`: `verifier` and `circuit` (`sma_v1` only), `result` default `fixed8`. A loop tool takes no
  `proof` key, and none may be named `model`.
- Example: `agent/guard/aid.fetch.example.json` with `agent/guard/system-prompt.fetch.txt`.

## Text protocol (FETCH.md section 4)

The first user message is v1's (GUARD-CONTEXT, GUARD-TRACE block, candidates) followed by a blank line and the
loop instructions:

````
You may gather more data before deciding. ...
GUARD-FETCH allow=api.coingecko.com,gamma-api.polymarket.com extract=json,text
```guard-fetch
{"url": "https://<allowed host>/<path>?<query>", "extract": {"json": "/json/pointer"}}
```
GUARD-TOOL pct_change kind=compute call=pctChange(int256,int256) args=decimal strings (fixed point 1e8)
GUARD-TOOL sma kind=zk circuit=sma_v1 args=1..16 non-negative decimal prices (their average)
```guard-tool
{"name": "<tool>", "args": ["<decimal>", "..."]}
```
````

A reply must have exactly one line starting with ```` ```guard ```` (```` ```guard ````, ```` ```guard-fetch ````
or ```` ```guard-tool ````); a call block's JSON runs to the next ```` ``` ```` line and may hold only `url` +
`extract` (`{"json": "<pointer>"}` or `{"text": [from, to]}`), or `name` + `args` (decimal strings). Each next
model request is the previous request's messages + `{"role": "assistant", "content": <reply>}` + the user message

```
GUARD-RESULT step=<trace index> kind=<fetch|compute|zk> name=<host or tool> status=<ok|error>
<result text>
GUARD-RESULT-END
```

## Notary: session label v1.5 (per-step admission)

Step 0 is admitted exactly as v1.3 (`GRD1`, `SessionRequest`, witness quorum, `SessionStart`); its attestation
is byte-identical to v1.3's (no step extension). Step `s >= 1`:

```text
prover -> notary:  b"GRD5" || u32_be(len) || {"chainId", "account", "slot", "step", "prevAttestation", "host", "expiry", "signature"}
notary -> prover:  u32_be(len) || {"ok": true, <StepStart>} | {"ok": false, "error": "<text>"}
```

- EIP-712 domain `GUARD SessionLog` v1 (as v1.x):
  `StepRequest(uint256 chainId,address account,uint64 slot,uint32 step,bytes32 prevAttestation,address host,uint64 expiry)`
  (signed by the account's sessionHost) and the notary's
  `StepStart(uint256 chainId,address account,uint64 slot,uint32 step,bytes32 prevAttestation,bytes32 clientRandom,uint64 admittedAt)`.
- Refusals (exact texts): `slot not started (step 0 not admitted)`, `step already admitted`, `step skipped`,
  `previous step not attested`, `wrong prevAttestation`, `host is not the slot's host`,
  `too many steps for the slot`, `step too late after the previous step: <g> s after step <s-1> (at most <m> s)`;
  and invalid requests (chain id, signature, `expiry` in the past or more than
  the allowed window ahead).
- `prevAttestation` = `keccak256(BCS(header))` of step `s-1`'s attestation (what the secp256k1eth signature is
  over; guard `TlsnAttestation.sol`). `client_random_s = sha256("GUARD-TLS-CR-STEP-v1" || client_random_0 ||
  u32_be(s) || prevAttestation)`; the follower refuses any other client random.
- The attestation of step `s` carries the slot's `guard.session.v2` (step 0's values, this session's `finishedAt`)
  and `guard.step.v1` = `abi.encode(uint32 step, bytes32 prevAttestation, uint64 admittedAt)`.
- The log (fsync'ed JSON lines, reloaded and re-validated on start) gains `step` lines (the signed StepStart) and
  `attested` lines (the hash of every attestation the notary signs for a labelled slot, step 0 included, written
  before the attestation is sent). Feed: `GET /sessions/{chainId}/{account}/{slot}/steps` →
  `{"steps": [StepStart..], "attestations": [{"step", "attestation"}..]}`.
- The notary caps a slot at 64 steps; `maxSteps` and `--max-slot-age` are the attesters' bounds.
- Step gap (audit B10): the notary refuses step `s` when `admittedAt(s) - admittedAt(s-1) > --max-step-gap-secs`
  (default 60; 0 = no bound), with `admittedAt(0)` = `startedAt`. Both times are signed in the attestations
  (`guard.step.v1`, `guard.session.v2`), so an attester can check the same bound; this repo's notary enforces it,
  the wire formats are unchanged. A refused step can never be admitted later, so the slot ends.
- A step whose notary connection fails before the notary answers (closed at a full notary's door, reset, timed
  out) or that is refused with a `..., retry` reason is retried by the prover on a new connection (4 attempts,
  1/2/4 s apart). Nothing was consumed; if the notary had admitted the step and the reply was lost, the retry is
  refused as `step already admitted` and the slot ends as it would have.

### Timing: what the host still chooses

The host runs the agent, so it decides when each step starts, within these bounds:

- **When the slot starts**: any time the account allows (`nextSlot`, the witnesses' and attesters' drand
  freshness: `startedAt` is within a few seconds of a fresh drand round, and `finishedAt` of the last step within
  `maxSlotAge`, default 240 s, of that round).
- **Between steps**: up to `--max-step-gap-secs` (60 s) from one step's admission to the next one's. The gap also
  holds the previous step's own session (the model's reply, the server's answer), so a host that delays a fetch
  has at most about `60 s - (that session's time)` of free choice per step, and the total over the slot is still
  bounded by `maxSlotAge`.
- **What it can do with that freedom**: poll the URL itself (outside the notary) and delay a fetch until the value
  suits it, within one gap; or abandon the slot (the slot is spent, `reportAbort`). It cannot choose the
  fetched value directly, re-run a step, or reorder steps (each step is admitted once, chained to the previous
  attestation). An attester that wants a tighter bound checks `admittedAt(s) - admittedAt(s-1)` itself, or a
  smaller `maxSlotAge`; the fetch's `Date` header is disclosed (the whole head is) for a server-side time.

## Fetches

`GET <target> HTTP/1.1\r\nHost: <authority>\r\nAccept: application/json\r\nUser-Agent: guard-fetch/1\r\nConnection: close\r\n\r\n`,
with the path and query exactly as in the URL (no normalisation; printable ASCII, no userinfo or fragment). The
request capacity is the request's size, the response capacity `maxResponseBytes` (a larger response fails the
session). Disclosed: the whole request; of the response, the whole head (status line, every header line, the
blank line), and for a 2xx response the body (`json`: the whole body, since a pointer cannot be checked against a
partly hidden document; `text`: bytes `[from, to)`, or the whole body when chunked). The head is disclosed whole
because a hidden header could be a framing header (`transfer-encoding`, `content-encoding`) or hide an earlier
`\r\n\r\n`; the request carries no cookies, so response headers hold nothing private.

The commitments partition the request and the whole response: one per disclosed range, one per hidden range
between them. `step-<s>.full.presentation.tlsn` (mode 0600) opens all of them and is the private witness of the
ZK slot proof. Every fetch step has it; with `"disclose": "full"` it opens the same bytes as the public presentation. It holds the full page: never publish it. Model steps have no such file, because their presentation
already opens every byte except the auth header value.

Result texts: the extracted value (`json`: the raw value with whitespace outside strings removed; `text`: the
bytes, UTF-8), or an error: `HTTP <code>`, `invalid JSON`, `JSON pointer not found`, `range out of bounds`,
`not UTF-8`, `result too large (<n> bytes)`, `unsupported response: content-encoding <x>`, .. Refused before any
traffic (no session, no notary step): `bad url`, `host not allowed`, `extractor not allowed`,
`fetch limit reached`, `request too large` (checked in this order).

## Hashes and files

| kind | name / toolId | inputHash | outputHash |
|---|---|---|---|
| model | `model` | keccak(request body) | keccak(response body, de-chunked) |
| fetch | URL host | keccak(request bytes); refused: of the request it would have sent, or of the URL if it does not parse (name `invalid`) | keccak(result text) |
| compute | tool name | keccak(abi.encode(target, calldata)) | keccak(returndata) |
| zk | tool name | keccak(abi.encode(verifier, toolId, publicInputs)) | keccak(abi.encode(publicOutputs)) |

Tool arguments are decimals at fixed point 1e8 (`2490` → `249000000000`, extra digits truncated); compute
calldata is `selector || int256 words` (or `selector || abi.encode(int256[])`); `sma_v1`'s public inputs are the
prices zero-padded to 16, then the count. Results render as signed integers (`int`) or 1e8 fixed point with
trailing zeros dropped (`fixed8`).

`slot-<n>/`: `step-<s>.presentation.tlsn` (JSON presentation of notary step `s`; step 0 also stays under its v1
name), `step-<s>.full.presentation.tlsn` (fetch steps, private), `step-start-<chainId>-<account>-<slot>-<s>.json` (the notary's StepStart), and `trace-bundle.json` with
`"version": "guard.trace.v2"`, `"loop": [{index, kind, name, step?, status?, result?, request?, presentation?,
target?, data?, seen?, verifier?, publicInputs?, publicOutputs?, proof?, toolId, inputHash, outputHash, ms}]` and
`"traceRoot"`. The manifest's `trace` gains `version`, `traceRoot`, a `loop` summary and `timingsMs.loop`.

## Spec choices and deviations

- **Formats follow GUARD's slot program** (`zk/rules`, which checks this agent's output in GUARD's
  `scripts/demo-zk.sh`; first written to match the removed attester's `attester/src/trace_loop.rs`): model steps are
  named `model`; fetch steps by the URL's host (no port); the bundle's notary step key is `step`; refused-fetch error
  texts are the program's (`bad url`, not `invalid call`).
- **StepRequest has two more fields than FETCH.md**: `host` (must be step 0's host) and `expiry` (bounds replay of
  a signed request). The notary signs a `StepStart` the prover saves, like v1.x starts.
- **Fetch steps never parse HTTP in the prover's notarisation (audit B7)**: the commitments are `extract`'s
  disclosed ranges and the gaps between them, over the whole request and the whole response, whatever the
  response's framing (gzip, HTTP/1.0, a repeated `content-length`, chunk trailers, invalid JSON, no length).
  Such a response is a step with the extractor's result (often `status=error`); with `"disclose": "full"` one
  that is not a complete final answer (`check_complete`: no proven length, a status other than 200/404/410) is
  refused after the TLS session. Model calls keep the strict parser.
- **A notarised step that fails ends the slot**: an MPC session error (including a response over
  `maxResponseBytes`), a compute call that reverts, a zk prover failure, an unknown tool, malformed tool
  arguments, a reply without exactly one call or decision block. The attester has no error form for those
  (only the five pre-network fetch refusals and errors of a notarised response are `status=error` steps), so
  continuing would produce an outcome no attester signs. The started slot is then aborted the v1.3 way.
- **No room, no call**: a call is made only if the loop can still end within the bounds (16 loop entries,
  `maxSteps` notarised steps, 32 trace steps in all); otherwise the slot ends with an error, not with a decision.
- **Session label off** (dev mode): the loop runs plain sessions, without step admission; attesters that require
  labels refuse such slots. Session label v1.4 (client acks) does not run trace v2 yet: the agent refuses before
  step 0.
- The notary does not read the chain for steps `s >= 1` (step 0's admission already did); it caps a slot at 64
  steps and leaves `maxSteps` / `maxSlotAge` to attesters.
- Presentations are JSON despite the `.tlsn` name FETCH.md section 7 gives them.

## Attack simulation (demo only)

`GUARD_SIMULATE_HOST_ATTACK` makes the agent act like a host that patched it, on the slot's first notarised fetch:
`fetch-url=<https url>` fetches that URL instead of the one the model asked for, `fetch-result=<text>` tells the
model (and the bundle) that text instead of the extracted result. The host runs the agent, so this adds no power;
it saves GUARD's `scripts/demo-zk.sh` (attack (z6), `fetch-result`) a second binary. GUARD's slot program refuses
both: no statement can be proven. (`scripts/demo-trace.sh`, attacks v3 and v4, used it too; it was removed with the
attester on 22 Dec 2026.)

## Stand-ins

- `guard-price-stub` (`notary/src/bin`): `GET /markets` = one market in Polymarket Gamma's shape
  (`outcomePrices` as a JSON string), anything else = CoinGecko `simple/price`; `POST /set?usd=..&yes=..`;
  `--tls-cert/--tls-key` for HTTPS (TLS 1.2 and 1.3).
- `model-server` in loop mode (a `GUARD-FETCH` line in the first message): fetch the price
  (`MODEL_SERVER_FETCH_PRICE_URL`, default CoinGecko when allowed, else the first allowed host), fetch a market
  (`MODEL_SERVER_FETCH_MARKETS_URL`; empty skips), call one tool (`MODEL_SERVER_GUARD_TOOL`, default the first
  listed; `none` skips) with `[previous price from memory, current]`, then decide as in v1 (buy the dip) and write
  `slot <n>: saw price <p>, did <x>; market yes <y>; <tool> <result>`.
