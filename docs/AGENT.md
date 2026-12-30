# Run an agent for a GUARD account

[GUARD](https://github.com/ElusAegis/GUARD) (not public yet) is a wallet that lets an AI agent act only with proof of which agent decided. This
page is about the agent's side: the program that asks the model, reads the pages and records everything for the proof.
GUARD's `docs/USE.md` covers the contracts, and its `docs/SESSIONS.md` the exact bytes.

> Not final: GUARD's proof program may still change. Real proofs of it were made and accepted, on a local chain only. Its demo checks a
> mock proof.

**The quickest way to see it** is GUARD's `scripts/demo-sessions.sh`. It starts every part on a local chain, with stand-ins for the model
and the pages.

## What you need

| | |
|---|---|
| An AID | who the agent is, with its prompt, and what it may do: [`aid/`](../aid) explains the format and has examples, such as [`trading.json`](../aid/examples/trading.json) and [`dao.json`](../aid/examples/dao.json) |
| An account that pins them | made with GUARD's contracts |
| A notary | [`notary/`](../notary) is a small server around TLSNotary's unmodified library. Somebody other than the agent's operator must run it, or the proof says nothing |
| The operator's key | signs the commitments and pays their gas. Use it for nothing else, and for one running agent only: another transaction could take a commitment's place |
| An Ethereum node | its JSON-RPC address |
| An API key | of at most 120 characters. The proof hides the key and shows its length |

## Run

```bash
cargo build --release
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out notary.key
target/release/notary --listen 127.0.0.1 --port 7048 --signing-key notary.key

MODEL_API_KEY=... target/release/agent --config agent.toml --print-plan        # check first, runs nothing
MODEL_API_KEY=... target/release/agent --config agent.toml --check-link        # is the link to the notary fast enough?
GUARD_HOST_KEY=0x... MODEL_API_KEY=... target/release/agent --config agent.toml
```

`--print-plan` prints two of the hashes that the account must hold, `aidHash` and `planHash`. It refuses an AID whose requests or pages may be too large for
the notary, or a key that is longer than the proof can hide. It also asks the model's server whether it takes the key and has the
model. That is free, but it doesn't show whether the account has credit left. It says so if the server gave no clear answer.
A run asks the same before each round, before its first commitment, and stops only if the server says that the key, the model or the payment is the problem. `--check-link` sets up three connections of the largest size that the
AID allows, sends nothing on them, and says whether your link is fast enough for a step. Run both before you put down a deposit.

A run holds up to two connections to the notary at a time, so the notary needs room for two for each agent, in all and for
its address, and one to spare for an agent that connects again. The notary's limits (sizes, time for the set-up, connections at once) are in [CLI.md](CLI.md#notary-server).

Copy [`agent.example.toml`](../agent/agent.example.toml) to `agent.toml` and change these settings. Run the agent without the
`.env` of the README: its values, such as `NOTARY_TYPE`, win over this file.

```toml
mode = "guard"

[notary]
mode = "remote_non_tls"
domain = "127.0.0.1"
port = 7048
signature = "secp256k1eth"

[guard]
aid = "aid.json"
account = "0x..."
chain_id = 31337                      # the same chain as in the AID
identity_registry = "0x..."           # the ERC-8004 registry
agent_id = "1"                        # the agent's number there
slot_genesis = 1606824023             # mainnet's; Sepolia: 1655733600
rpc_url = "http://127.0.0.1:8545"
duties = "0x..."                      # who opens rounds: WalletRounds or ProviderPool
session_log = "0x..."                 # takes the commitments
verifier = "0x..."                    # CommittedSlotVerifier
zk_proving_secs = 900                  # time that your machine needs for the proof, see below
out_dir = "guard-out"
```

The settings `duties`, `verifier` and `allow_test_drand` were called `pool`, `trace_verifier` and `allow_test_beacon` before.
The old names and flags still work. The environment variable for `verifier` is still `GUARD_TRACE_VERIFIER`.

Always set `zk_proving_secs`: the agent refuses to run without it. It starts only if the round has 420 s and twice that time left,
so that a failed proof can be made again. The example AIDs give a round 2,400 s, which allows 990 at most. If your machine needs
longer, the AID needs a longer `run.deadlineSecs`. Our real proofs took 8.5 to 13.5
minutes each on an Apple M1 Pro.

If the AID lists several models, the account was made for one of them: name it with `model` under `[model]`. The agent runs
`pagesAtOnce` 1 only.

## What happens in a run

Each model call and each page is one step, on its own connection. The host commits to that connection with `c`, a hash of a
secret salt, both TLS randoms and the server's key. The random value that comes out later is hashed with `c`, the salt, the
question, the account and the step into `V`, which the request must carry. The *duty* is the round that the account has to
answer. `connect_lead_secs` is 3 and `settle_secs` 4 by default. For each step, the agent

1. sets up the MPC session with the notary, and picks the first L1 slot, with
   start time `T`, that is at least `connect_lead_secs` ahead. It skips a slot for which the
   block that gives the random value would be the first of an epoch: those blocks are replaced more often;
2. connects to the server at `T - connect_lead_secs`, and reads both randoms
   and the server's ephemeral key from the TLS handshake. No application byte
   can leave before that. It then sends the hold
   request, a token count or `HEAD /`, so that the server keeps the connection.
   Its reply is read, and checked, only when the connection is over;
3. sends `commit(account, step, c, T)` to the `SessionLog` with the operator's
   key. It counts only in the block with timestamp `T`;
4. waits for the random value. `drand`: the round that the `Committed` event
   names, with its signature checked. `ethereum-blockhash` (`blockhash` in the files): the hash of the second block after
   the commitment's. `ethereum` (`beacon` in the files): the root that the `SessionLog` reads from the
   third block after it. The request leaves `settle_secs` into the slot of that
   second or third block. If the block came later than that, one more block must
   build on it. All blocks are read again right before the request leaves;
5. sends the request with V where such requests hold random text anyway: in
   `metadata.user_id` of a model call, or in a last query parameter `_=V` of a
   fetch.

**Two steps at once.** After a page the next request always goes to the model. So the agent
does 1 to 3 for that model call as soon as the page's commitment is on chain, while the page still waits for its
random value. The request itself leaves only once the page has been read, and after the model call's own random value.
After a model call the agent waits for the reply, because only the reply says which page comes next, or that none does.

- The contract's rules stay the same: one connection per step, committed in order, before its random value is known.
- The size of the page's result is not known yet, so the session has room for the longest one that the AID allows. That is
  about 11 MB more traffic to the notary for each KB that the result stays below it.
- The early connection has one try. If it fails or misses its slot, the agent opens another one after the page.
- The time for the step after the model call counts from the earlier commitment. A page that takes more than about 12 s to
  read and prove therefore shortens the time for the model's reply.
- So the agent first compares both orders. It takes the slowest page, reply and local tool of the run so far (10 s for a page if it has read
  none) and the slowest set-up for its size, all half as much again. If the steps would be late at once but not one after the
  other, it waits for the page, unless the model call is the last step anyway. This is an estimate: a page that is much
  slower than the ones before can make either order late.
- The times of the commitments are public. Two that are one or two slots apart show that the first was a page.

If the block at `T` lacks the commitment, that is a miss: the connection is
dropped and the step starts over with a new one, as long as the AID's windows
allow it and the duty's deadline leaves 84 s and `zk_proving_secs`. The same
goes for a commitment whose block is replaced before the request leaves. The
request was not sent, so this is safe.
Once a commitment is on chain, its step is never tried on another connection:
a 429, a 5xx, a dropped connection or a failed fetch then ends the slot with an
error, and without a proof.

A run that ends with an outcome leaves these files in `<out_dir>/slot-<slot>-block-<block>`, with `<k>` for the number of the step. GUARD's `guard-session-host`, the importer, turns them
into a proof. Notes and notebooks for later runs are in `<out_dir>/memory` and `<out_dir>/notebook`.

| File | Holds |
|---|---|
| `commitment-<k>.try-<n>.json` | salt, randoms, key and transaction of try `n`, written before the transaction is sent. A later run reads from the chain whether one of them landed |
| `commitment-<k>.json` | the evidence for the importer, written before the request is sent: the fields of the commitment, `random`, `randomness`, the transaction, `misses`, `timings` in ms |
| `step-<k>.presentation.tlsn` | what the notary signed: the request and the reply, without the API key |
| `step-<k>.full.presentation.tlsn` | only for a page: the whole request and page with every commitment opened, which the importer needs. Don't publish it |
| `drand-<k>.json` | with `drand` only: `round` and `sigG1`, the arguments of `DrandBeacon.submit(uint64,bytes)`. The agent does not send it: the round must be on chain before the proof is |
| `trace-bundle.json` | the steps in order, with their inputs and results, as the proof takes them |
| `manifest.json` | what the run decided, and everything that it rests on |
| `model-calls.jsonl` | the reply and the tokens of each model call, written at once, so a run that fails later has it too |
| `run.jsonl` | the run for people and for replays, without the API key: [RUN-FILE.md](RUN-FILE.md). For a private AID only with `run_file_private = true` |
| `tls_<model>_single_shot_<time>.json` | the same as `step-0.presentation.tlsn`, under the prover's own name |

Without an open round the agent stops with an error and opens no connection. A whole reply without a valid decision ends the run as "void": no action, exit
code 0, and still a provable outcome.

## Test it

```bash
scripts/e2e-committed.sh          # a local chain, stand-in contracts and the unmodified notary
```

`RANDOM_FROM=blockhash` or `drand` tries another random value, and `BENCH=1 REPEAT=4` only measures the times.
