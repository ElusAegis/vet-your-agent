# zkml-agent

A GUARD agent whose decisions are proven with zkML and checked **on chain**, with no notary, attester or
validator. It is the zkML direction of GUARD's anti-cherry-picking work; the contracts and the full argument are
in [ElusAegis/guard](https://github.com/ElusAegis/guard) (`src/zkml/`, `docs/ZKML.md`).

The policy is a small MLP over the last 16 basis-point returns of an on-chain price feed. It outputs three logits
(SELL, HOLD, BUY). EZKL (Halo2 over KZG/BN254) proves the inference, and guard's `ZkmlVerifier` checks the proof
with the Solidity verifier EZKL generates.

At any moment the account has exactly one acceptable outcome, and the agent only computes it:

1. The root calls `activate()` once, which anchors the first decision two drand rounds ahead. Each later decision
   is anchored a fixed number of rounds (the cadence) after the previous anchor, whenever the previous outcome
   landed. `currentAnchor(account)` gives the live round `R`.
2. At the round's time `T`, the agent fetches round `R` from drand. It submits the round to `DrandBeacon`, which
   checks the BLS signature on chain (EIP-2537).
3. It reads the slot's inputs from `ZkmlVerifier.slotInputs`: the 17 feed rounds up to `T` and their integer
   returns. It proves the circuit on them, and checks that its own features equal the chain's. A stale feed forces
   HOLD and needs no proof.
4. `expectedIntent` turns the logits and the beacon into the one swap or NoAction. The agent submits it with
   `abi.encode(proof, logits)` as evidence.

## Use

```sh
pip install -e zkml-agent                       # ezkl 23.0.5, torch, web3, py_ecc
zkml-agent build out/zkml                       # train (seeded), compile, keys, Halo2Verifier.sol (~5 s)
# local demo, from a guard checkout next to this repo:
ZKML_PY=$(which python) scripts/demo-zkml.sh 6
```

`zkml-agent bench out/zkml --n 50` times witness, proof and local verification on random windows. Set
`ZKML_MACHINE` to label the numbers.

`zkml-agent run` needs only `SUBMITTER_PK` for gas. `zkml-agent market` is the stand-in market used in local runs:
a random walk pushed to the feed, the mock DEX and the oracle.

## Files

| File | What it does |
|---|---|
| `zkml_agent/model.py` | Policy, integer features (they match the Solidity code exactly), and a synthetic training set |
| `zkml_agent/build.py` | ONNX export, EZKL settings (public inputs and outputs, fixed weights, 2^12 rows), SRS, keys, and the EVM verifier |
| `zkml_agent/prover.py` | Witness, proof, and local verification. Checks that the instances equal the on-chain features |
| `zkml_agent/cli.py` | `build`, `run` (the agent loop) and `market` |
| `zkml_agent/bls.py` | drand compressed points to EIP-2537 encodings |
| `zkml_agent/vectors.py` | Test vectors for guard's `test/zkml` |

## Limits of this prototype

- **The SRS is local.** `build` runs `ezkl.gen_srs`, so whoever runs it could forge proofs. A deployment uses a
  ceremony SRS through `ezkl.get_srs` and pins its hash.
- **The weights are public**, since they are fixed in the verifying key. Anyone can therefore prove a slot, which
  is what makes withholding pointless. Private weights would need `param_visibility = "hashed"` with a published
  commitment. Only the operator could then prove, so withholding would again need the bond or abort rule of
  session label v1.2.
- **The model is a toy**, trained on synthetic data. The point is the binding, not the strategy.
