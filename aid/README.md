# guard-aid

An Agent Identity Document (AID) says who an agent is: which model thinks, with which instructions, what it may read, and
which contract calls it may end with. An account pins the hash of one AID, and a proof shows that a run kept to it.

This library is the one reader of the format `guard-aid/2`. The agent in this repository uses it, so do guard's importer
and any website, and all of them accept and refuse the same documents.

| File | What it is |
|---|---|
| [`examples/trading.json`](examples/trading.json) | an agent that reads the ETH price and swaps or holds |
| [`examples/dao.json`](examples/dao.json) | an agent that judges proposals for a DAO |
| [`schema.json`](schema.json) | every member explained, and who enforces it (`x-enforcedBy`); for forms and editors |
| [`tests/refused.json`](tests/refused.json) | 155 changes to the examples that must be refused, each with its errors |

The schema knows less than the library: it cannot say, for example, that `run.startFrom` must name a tool that shows a
block. So check a document with the library.

## The hash

`hash = keccak256(JCS(document))`, with JCS the canonical JSON of RFC 8785. Spaces and the order of members do not change
it. A document with a member twice is refused, and so is a number that two readers might write differently (`1.0`, `1e3`).

## In Rust

```rust
let aid = guard_aid::Aid::parse(&text)?; // or all problems at once, each with its path
println!("{:x?} {}", aid.hash, aid.document.run.max_steps);
```

## In a web page

```bash
rustup target add wasm32-unknown-unknown
cargo build --release -p guard-aid --target wasm32-unknown-unknown   # target/wasm32-unknown-unknown/release/guard_aid.wasm
```

```js
const { instance } = await WebAssembly.instantiate(await (await fetch("guard_aid.wasm")).arrayBuffer());
const { memory, alloc, check } = instance.exports;

/** The hash, or what is wrong: { hash: "0x..." | null, errors: [{ path: "run.maxSteps", message }] } */
export function checkAid(text) {
  const bytes = new TextEncoder().encode(text);
  const at = alloc(bytes.length);
  new Uint8Array(memory.buffer, at, bytes.length).set(bytes);
  const answer = check(at, bytes.length);
  const length = new DataView(memory.buffer).getUint32(answer, true);
  return JSON.parse(new TextDecoder().decode(new Uint8Array(memory.buffer, answer + 4, length)));
}
```
