"""Witness + proof for one slot, with the exact public instances the on-chain verifier rebuilds."""

from __future__ import annotations

import asyncio
import json
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import ezkl

from .model import features_bps, to_model_input

# BN254 scalar field (Halo2/KZG instances).
R = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001


def felt_to_int(x: int) -> int:
    """Signed value of a field element (instances encode negatives as R - |x|)."""
    return x - R if x > R // 2 else x


@dataclass
class Proof:
    bps: list[int]  # public inputs (WINDOW signed integers)
    logits: list[int]  # public outputs (3 signed integers, scale 2^out_scale)
    proof_hex: str  # bytes for Halo2Verifier.verifyProof(bytes, uint256[])
    instances: list[int]  # field elements, inputs then outputs
    witness_s: float
    prove_s: float
    verify_s: float


def prove(build_dir: Path, prices: list[int]) -> Proof:
    build_dir = Path(build_dir)
    bps = features_bps(prices)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        data = tmp / "input.json"
        data.write_text(json.dumps({"input_data": [to_model_input(bps)]}))
        wit, prf = tmp / "witness.json", tmp / "proof.json"
        srs = str(build_dir / "kzg.srs")
        t0 = time.perf_counter()
        res = ezkl.gen_witness(str(data), str(build_dir / "policy.compiled"), str(wit))
        if asyncio.iscoroutine(res):
            asyncio.run(res)
        t1 = time.perf_counter()
        ezkl.prove(str(wit), str(build_dir / "policy.compiled"), str(build_dir / "pk.key"), str(prf), srs_path=srs)
        t2 = time.perf_counter()
        ok = ezkl.verify(str(prf), str(build_dir / "settings.json"), str(build_dir / "vk.key"), srs_path=srs)
        t3 = time.perf_counter()
        if not ok:
            raise RuntimeError("local verification failed")
        p = json.loads(prf.read_text())
    inst = [int.from_bytes(bytes.fromhex(h), "little") if isinstance(h, str) else int(h) for h in p["instances"][0]]
    ins = [felt_to_int(x) for x in inst]
    if ins[: len(bps)] != bps:
        raise RuntimeError(f"instances do not match on-chain features: {ins[:len(bps)]} vs {bps}")
    proof_hex = p.get("hex_proof") or "0x" + bytes(p["proof"]).hex()
    return Proof(bps, ins[len(bps) :], proof_hex, inst, t1 - t0, t2 - t1, t3 - t2)
