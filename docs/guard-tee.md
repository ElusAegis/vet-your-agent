# GUARD TEE agent (`tee-agent`)

`tee-agent` runs the VeriTrade agent inside a TEE for a GUARD account, under guard.tee.v1. The protocol, encodings,
attack table and limitations are in guard's [`docs/tee-session-spec.md`](https://github.com/ElusAegis/guard/blob/develop/docs/tee-session-spec.md).
This page covers the agent side.

In short: k-of-n witnesses admit at most one quoted enclave per `(chainId, account, slot)` and each hands it an
encrypted entropy share. The enclave mixes the shares with a drand round into a seed, reads balances and oracle
prices at the last block at or before the drand round's time, makes one model call, settles the decision, and escrows its signed outcome encrypted to the
witnesses, as one enclave-signed bundle that witnesses relay to each other before answering the host. The host only relays ciphertexts. The platform is simulated (`guard-sim-tee/1`); it is not a security
boundary.

## Crate layout

| File | What |
| --- | --- |
| `src/enclave.rs` | the trusted part: `Begin` (fresh keys, quote), `Run` (single use: admissions, shares, seed, inputs, prompt, model call, decision, sealed and padded escrows), `Info` |
| `src/host.rs` | the untrusted operator: Unix-socket client for the enclave, admission round trip, escrow forwarding, quorum, submit, report-abort, attack modes |
| `src/sim.rs` | simulated platform: measurement (sha256 of this binary), vendor-key quotes |
| `src/crypto.rs` | tagged hashing, ECIES (copy of guard `attester/src/tee/crypto.rs`) |
| `src/wire.rs` | messages and digests (copy of guard `attester/src/tee/wire.rs`) |
| `src/aid.rs` | the AID `tee` section (copy of guard `attester/src/tee/aid.rs`, with `from_json`) |
| `src/decision.rs` | CANDIDATE lines, distribution parsing, draw and pick (mirrors guard `attester/src/tee/evaluate.rs`) |
| `src/lib.rs` | `sol!` bindings: account (`executeAgent`, `recordNoAction`, `reportAbort`), ERC-20, oracle |
| `src/main.rs` | the CLI |
| `prompts/system-prompt-sample.txt` | system prompt for `decision: sample` |

The copied modules must match guard byte for byte in what they produce. Test vectors pin this:
guard's `attester/tests/tee_vectors.rs` writes `tee-agent/tests/vectors/tee.json`, and `tee-agent/tests/vectors.rs`
checks this crate against it. Change both sides together.

The agent crate is also built as a library (`agent/src/lib.rs`), so the enclave reuses its GUARD-CONTEXT, menu
builder and envelope code.

## Subcommands

| Command | Who runs it | What |
| --- | --- | --- |
| `measure [--vendor-key K]` | AID author | prints the measurement for `aid.tee.measurement` and, with a key, the vendor address for `aid.tee.vendorKeys` |
| `enclave --socket S --vendor-key K --rpc URL --drand-chain F [--model-port P] [--model-ca PEM]` | the TEE | serves the enclave on a Unix socket; `MODEL_API_KEY` is read here only |
| `host --socket S --rpc URL --account A --host-key K [--submit-key K] --witness URL... --drand-url U --drand-chain F --aid F --system-prompt F [--slots N] --attack M --out DIR` | operator | runs slots and writes `slot-<n>.json` reports with timings |
| `submit --rpc URL --account A --key K --witness URL... --threshold k` | anyone | submits the current slot from the witnesses' published attestations |
| `report-abort --rpc URL --account A --key K --witness URL... --threshold k [--missed]` | anyone | aborts the current slot from k published `SessionStart`s after the grace; `--missed` first asks witnesses to declare a scheduled slot missed |

Keys also come from `TEE_VENDOR_KEY`, `TEE_HOST_KEY`, `TEE_SUBMIT_KEY`; the RPC from `GUARD_RPC`. Run `tee-agent
<cmd> --help` for the full flag list.

## Host attack modes (`--attack`)

| Mode | The host... | Expected result |
| --- | --- | --- |
| `none` | runs the slot honestly | k attestations, submitted |
| `parallel:<n>` | begins n enclaves for one slot and races their admissions | at most one quorum; otherwise the slot aborts |
| `restart` | abandons an admitted enclave and begins a new one | the new one gets no quorum; slot aborts |
| `drop` | runs the enclave, then drops the escrow | drop is blind (equal-length ciphertexts); slot aborts |
| `no-submit` | forwards the escrow but does not submit | anyone submits from the witness feeds |
| `stale-round` | asks for admission on an old drand round | witnesses refuse |
| `fake-admissions` | feeds the enclave admissions it signed itself | enclave refuses |
| `split-rounds` | asks each witness on a different fresh drand round | no enclave can run; witnesses re-sign their starts at the latest time, so the slot still aborts |
| `peek` | forwards the escrow bundle to one witness, reads its verdict, withholds the rest | that witness relayed the bundle to its peers before answering; k attestations are already public |

guard's `scripts/demo-tee.sh` runs all of them (plus a foreign vendor key) against a local chain.

## Decision prompt (`decision: sample`)

The user message is: the GUARD-CONTEXT line; a "Decide the action for slot ..." line; the on-chain inputs as a JSON
array (`symbol`, `token`, `decimals`, `balanceRaw`, `priceUsdE18`) at the stated block; the permitted actions as
`- <id>: <description>`; the answer instructions; then one `CANDIDATE <id> <single-line guard JSON>` line per action;
and finally the line `ANSWER-FORMAT distribution`.

The model must answer with a few sentences at most, then exactly one block:

````
```distribution
{"c1": 4000, "c2": 1500, "c3": 1500, "noAction": 3000}
```
````

Every key is a candidate id or `noAction`; weights are non-negative integers in basis points summing to exactly
10000. Duplicate keys, unknown ids, a second block or a wrong sum are refused, and the session ends without an
outcome. The enclave then computes `draw = uint256(tagged("GUARD-TEE-DRAW-v1", seed)) mod 10000` and takes the
first entry, in menu order with `noAction` last, whose cumulative weight exceeds it. A drawn `noAction` carries reason
`"stated-distribution draw"`.

In `decision: pick` mode the model copies one CANDIDATE JSON into a ```` ```guard ```` block, or answers
`{"noAction": true, "reason": ...}`, as in the TLSNotary agent.

The mock `model-server` answers the distribution format when it sees `ANSWER-FORMAT distribution`; with
`--policy random` the weights vary per request, like a real model's.
