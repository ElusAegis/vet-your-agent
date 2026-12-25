# The run file: guard-run/2

One JSON file says what an agent did. The AID says what it **may** do, the run says what it **did**, and the run names the AID's hash.
The host is whoever runs the agent, elsewhere also called operator or provider. The asker is the contract that the account
answers to, such as a DAO's. In committed sessions, each connection is committed on Ethereum before its request ([AGENT.md](AGENT.md)).

> Approved on 24 December 2026. The Rust agent writes it as `run.jsonl` in the directory of each run with committed sessions (`agent/src/guard/run_file.rs`).

## Two shapes, the same content

1. **One file** (`*.run.json`): a header, `runs` (one per host and question, with its `account`) and `chainEvents`.
2. **JSON lines** (`*.run.jsonl`), for an agent that writes while it works: line 1 is the header with `host`, `account`, `asker` (if needed) and `question`, then one event per line. A run that breaks off leaves a readable file, and a live view can follow it. Lines may be out of order, because a reply is written once the agent has read it, and because the connection of a model call can open while the page before it is still open: sort by `t`. A run that is started again in its directory goes on in the same file, with another `start` line; an `end` before the last `start` does not count. A run without an `end` is still going, or its agent was killed.

```json
{"format": "guard-run/2", "aidHash": "0xa2de...", "host": "operator-1", "question": "7"}
{"t": 1798096607000, "kind": "commit", "step": 0, "commitment": "0x6371...", "block": 73}
{"t": 1798096626582, "kind": "reply", "step": 0, "call": {"name": "read_page", "input": {"url": "https://crates.io/..."}}}
```

## Events of a run, and who stands behind each

| kind | what it says | who stands behind it |
|---|---|---|
| `start` | What the agent read before its first question. The contract reads the same values again, or refuses. | the contract reads it again |
| `connect` | A connection was opened together with the notary. Only the host says this. | only the host |
| `commit` | The commitment that names this connection, on Ethereum. | Ethereum |
| `random` | The number that came after the commitment. | Ethereum (or drand) |
| `request` | What was asked. The notary signed a sealed record of it. | the notary's signature |
| `reply` | What came back, under the same signature. | the notary's signature |
| `signed` | The notary signed the record of this step. | the notary's signature |
| `compute` | An exact calculation. The contract runs it again, or the proof if the AID says `zk-program`. | whoever runs it again |
| `refused` | A call that the agent turned down, with no connection opened. | only the host; the same words come back in the next signed request |
| `end` | How the run ended. It repeats the last reply in short. | Claude's last signed reply |
| `proof` | The proof over all steps. | the proof itself; a stand-in proves nothing |

`t` is Unix time in ms. `est: true` marks a time that was worked out later. Times, token counts and sizes are the host's word, except block times.

## Events of the chain

Ethereum stands behind all of these, and anybody can add them later from the contract's log.

| kind | what it says |
|---|---|
| `asked` | A question or a round was opened. |
| `drawn` | The hosts for this question were drawn. |
| `answered` | A proven answer was accepted. |
| `acted` | The account accepted a decision and carried it out. |
| `slashed` | A host stayed silent and lost its stake. |
| `closed` | The question was closed. |

## Rules

1. **The file proves nothing by itself.** The contract checks the proof, the notary's key and the commitments. A viewer has to say so.
2. **`standIns` is honest.** The agent names what it can tell by itself, and whoever publishes the run adds the rest. A mock proof, a test page, a local chain or a jumped clock is named there, and a mock proof has `type: "stand-in"`.
3. **No secrets.** No API key, even if a page or a reply repeats it (the agent writes `[key]` instead), no authorization header, no cookie, no account id of the model's API. A writer leaves headers out completely.
4. **Private agents.** `aid` and `prompt` may be left out; `aidHash` stays. The Rust agent writes no run file for a private AID, unless `run_file_private = true`: then the file holds the prompt and the texts of the run, but not the AID, because the salt is in it.
5. **One AID, several DAOs.** If the AID says `<asker>` in place of the question contract, each run names that contract in `asker`. So runs can be grouped by DAO.
6. A page's value may be cut. Then `length` gives its full length.
7. **Answers with numbers.** `word` holds the chosen word, `values` everything else, such as a percentage for each option. If every answer makes the same call, `word` is the text that goes into the call as a hash, such as `yes`. If there is no such text, or more than one, it is the name of the tool that ends the run. Only the contract checks that such a text is an option.
8. **Private text needs a choice.** The agent writes its note between runs only with `run_file_private = true`. Otherwise the note reads `[private]`. The prompt of an AID that is not private is public: `aid` holds it, and `prompt` repeats it only with the same setting. Claude's own words and the arguments of a calculation can still give a note away, such as the price that the trading example keeps in it. The private notebook follows the same switch: `[private]` stands for its text in `start` and for what a call writes into it.
9. **`failed` and `void`** come with an `error`, which a decision never has.
10. **Texts of web pages** go in without payment addresses and email addresses, and so do Claude's words. Web addresses stay as they are.
11. Readers skip fields they don't know, and refuse kinds they don't know. A new kind means a new version.

The JSON Schema is `guard-run-2.schema.json`, beside this file. It describes the one-file shape: to check a `run.jsonl`, put its events into `runs[0].events` first.

## Decided and open

- The agent writes only its own run. `chainEvents` is added by whoever reads the chain.
- `trace` is kept free as a name: it will let a reader check a run against its proof.
- Should the file carry the signed records themselves, or name them? Our proposal: name them, since they are large and hold the full page.
