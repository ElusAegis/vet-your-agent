# Run an agent for a GUARD account

[GUARD](https://github.com/ElusAegis/GUARD) (not public yet) is a wallet that lets an AI agent act only with proof of which agent decided. This
page is about the agent's side: the program that asks the model, reads the pages and records everything for the proof.
GUARD's `docs/USE.md` covers the contracts, and its `docs/SESSIONS.md` the exact bytes.

> Not final: GUARD's proof program still changes, and no real proof of it has been made yet. Its demo checks a mock proof.

**The quickest way to see it** is GUARD's `scripts/demo-sessions.sh`. It starts every part on a local chain, with stand-ins for the model
and the pages.

## What you need

| | |
|---|---|
| An AID | who the agent is, with its prompt, and what it may do: [`aid/`](../aid) explains the format and has two examples, [`trading.json`](../aid/examples/trading.json) and [`dao.json`](../aid/examples/dao.json) |
| An account that pins them | made with GUARD's contracts |
| A notary | [`notary/`](../notary) runs TLSNotary's released code. Somebody other than the agent's operator must run it, or the proof says nothing |
| The operator's key | signs the commitments and pays their gas. Use it for nothing else, and for one running agent only: another transaction could take a commitment's place |
| An Ethereum node | its JSON-RPC address |
| An API key | of 108 characters, as Anthropic gives out today. The proof hides the key and shows its length |

## Run

```bash
cargo build --release
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out notary.key
target/release/notary --listen 127.0.0.1 --port 7048 --signing-key notary.key

MODEL_API_KEY=... target/release/agent --config agent.toml --print-plan        # check first, runs nothing
MODEL_API_KEY=... target/release/agent --config agent.toml --check-link        # is the link to the notary fast enough?
GUARD_HOST_KEY=0x... MODEL_API_KEY=... target/release/agent --config agent.toml
```

`--print-plan` prints the hashes that the account must hold. It refuses an AID whose requests or pages may be too large for
the notary, or a key of another length than the proof hides. `--check-link` sets up three connections of the largest size that the
AID allows, sends nothing on them, and says whether your link is fast enough for a step. Run both before you put down a deposit.

A run holds up to two connections to the notary at a time, so the notary needs room for two for each agent, in all and for
its address, and one to spare for an agent that connects again. The notary's limits (sizes, time for the set-up, connections at once) are in [CLI.md](CLI.md#notary-server).

Copy [`agent.example.toml`](../agent/agent.example.toml) to `agent.toml` and change these settings:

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
rpc_url = "http://127.0.0.1:8545"
pool = "0x..."                        # who opens rounds: WalletRounds or ProviderPool
session_log = "0x..."                 # takes the commitments
trace_verifier = "0x..."              # CommittedSlotVerifier
zk_proving_secs = 900                 # time that your machine needs for the proof
out_dir = "guard-out"
```

If the AID lists several models, the account was made for one of them: name it with `model` under `[model]`. The agent runs
`pagesAtOnce` 1 only.

## What happens in a run

For each model call and each page, the agent

1. sets up the MPC session with the notary, and picks the first L1 slot, with
   start time `T`, that is at least `connect_lead_secs` ahead. If the next block
   gives the random value, it skips the last slot of an epoch: the first blocks
   of an epoch are replaced more often;
2. connects to the server at `T - connect_lead_secs`, and reads both randoms
   and the server's ephemeral key from the TLS handshake. No application byte
   can leave before that. With `ethereum` and `ethereum-blockhash` it then sends the hold
   request, a token count or `HEAD /`, so that the server keeps the connection.
   Its reply is read, and checked, only when the connection is over;
3. sends `commit(account, step, c, T)` to the `SessionLog` with the operator's
   key. It counts only in the block with timestamp `T`;
4. waits for the random value. `drand`: the round that the `Committed` event
   names, with its signature checked. `blockhash`: the hash of the block after
   the commitment's. `beacon`: the root that the `SessionLog` reads from the
   second block after it. The request leaves `settle_secs` into the slot of that
   first or second block. If the block came later than that, one more block must
   build on it. All blocks are read again right before the request leaves;
5. sends the request with V where such requests hold random text anyway: in
   `metadata.user_id` of a model call, or in a last query parameter `_=V` of a
   fetch.

**Two steps at once.** After a page the next request always goes to the model. So with `ethereum` and `ethereum-blockhash`
the agent does 1 to 3 for that model call as soon as the page's commitment is on chain, while the page still waits for its
random value. The request itself leaves only once the page has been read, and after the model call's own random value.
After a model call the agent waits for the reply, because only the reply says which page comes next, or that none does.

- The contract's rules stay the same: one connection per step, committed in order, before its random value is known.
- The size of the page's result is not known yet, so the session has room for the longest one that the AID allows. That is
  about 11 MB more traffic to the notary for each KB that the result stays below it.
- The early connection has one try. If it fails or misses its slot, the agent opens another one after the page.
- The time for the step after the model call counts from the earlier commitment. A page that takes more than about 12 s to
  read and prove therefore shortens the time for the model's reply.
- The times of the commitments are public. Two that are one or two slots apart show that the first was a page.

If the block at `T` lacks the commitment, that is a miss: the connection is
dropped and the step starts over with a new one, as long as the AID's windows
allow it and the duty's deadline leaves 72 s and `zk_proving_secs`. The same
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

Without an open round the agent does nothing. A whole reply without a valid decision ends the run as "void": no action, exit
code 0, and still a provable outcome.

## Test it

```bash
scripts/e2e-committed.sh          # a local chain, stand-in contracts and the unmodified notary
```

`RANDOM_FROM=blockhash` or `drand` tries another random value, and `BENCH=1 REPEAT=4` only measures the times.
