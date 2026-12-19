"""Build the circuit: train (seeded), export ONNX, EZKL settings, compile, SRS, keys, EVM verifier.

    python -m zkml_agent.build OUT_DIR [--srs-path PATH]

Without --srs-path a KZG SRS is generated locally with ezkl.gen_srs: fine for a demo, NOT for production (whoever
made it can forge proofs). A real deployment takes a ceremony SRS (ezkl.get_srs downloads the PSE perpetual
powers of tau) and pins its hash.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import time
from pathlib import Path

import ezkl

from .model import INPUT_SCALE, LOGROWS, WINDOW, features_bps, to_model_input, train


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("out", type=Path)
    ap.add_argument("--srs-path", type=Path)
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args()
    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)
    t = {}

    import torch

    t0 = time.perf_counter()
    model, acc = train(args.seed)
    model.eval()
    t["train_s"] = time.perf_counter() - t0
    onnx_path = out / "policy.onnx"
    torch.onnx.export(
        model, torch.zeros(1, WINDOW), onnx_path, input_names=["x"], output_names=["logits"], dynamo=False
    )

    # A calibration window: a gentle up-trend.
    prices = [100_000_000 + 40_000 * i for i in range(WINDOW + 1)]
    data = {"input_data": [to_model_input(features_bps(prices))]}
    data_path = out / "calibration.json"
    data_path.write_text(json.dumps(data))

    ra = ezkl.PyRunArgs()
    ra.input_visibility = "public"
    ra.output_visibility = "public"
    ra.param_visibility = "fixed"  # weights are baked into the verifying key: the VK *is* the model commitment
    ra.input_scale = INPUT_SCALE
    ra.param_scale = INPUT_SCALE
    # Small range-check tables keep the circuit at 2^LOGROWS rows (the default 2^14 decomposition base would force
    # 2^17 rows and a ~550 MB proving key for an ~840-row model).
    ra.decomp_base = 2**10
    ra.decomp_legs = 3
    ra.lookup_range = (-(2**10), 2**10)
    settings = out / "settings.json"
    compiled = out / "policy.compiled"
    vk, pk = out / "vk.key", out / "pk.key"
    srs = args.srs_path or out / "kzg.srs"

    t0 = time.perf_counter()
    assert ezkl.gen_settings(str(onnx_path), str(settings), py_run_args=ra)
    s = json.loads(settings.read_text())
    s["run_args"]["input_scale"] = INPUT_SCALE  # keep exact: calibration must not move the input scale
    # gen_settings sizes the circuit for its default tables; ours need 2^LOGROWS rows (num_rows ~1k, 2^10 tables).
    s["run_args"]["logrows"] = LOGROWS
    settings.write_text(json.dumps(s))
    assert ezkl.compile_circuit(str(onnx_path), str(compiled), str(settings))
    logrows = json.loads(settings.read_text())["run_args"]["logrows"]
    if not args.srs_path:
        ezkl.gen_srs(str(srs), logrows)
    t["compile_s"] = time.perf_counter() - t0

    t0 = time.perf_counter()
    assert ezkl.setup(str(compiled), str(vk), str(pk), srs_path=str(srs))
    t["setup_s"] = time.perf_counter() - t0

    sol, abi = out / "Halo2Verifier.sol", out / "Halo2Verifier.abi"
    t0 = time.perf_counter()
    async def _evm() -> None:
        await ezkl.create_evm_verifier(str(vk), str(settings), str(sol), str(abi), srs_path=str(srs))

    try:
        asyncio.run(_evm())
    except RuntimeError as e:
        # EZKL writes the Solidity file, then tries to fetch solc to compile it (offline here); forge compiles it.
        if not sol.exists():
            raise
        print(f"note: create_evm_verifier wrote {sol.name} but could not self-compile it: {e}")
    if not abi.exists():
        abi.write_text("[]")
    t["evm_verifier_s"] = time.perf_counter() - t0

    meta = {
        "window": WINDOW,
        "input_scale": INPUT_SCALE,
        "logrows": logrows,
        "out_scale": json.loads(settings.read_text())["model_output_scales"][0],
        "accuracy_synthetic": acc,
        "sha256": {p.name: _sha256(p) for p in (onnx_path, settings, vk, sol)},
        "srs": "local gen_srs (demo only)" if not args.srs_path else str(args.srs_path),
        "timings": t,
        "machine": os.environ.get("ZKML_MACHINE", "unlabelled"),
        "ezkl": getattr(ezkl, "__version__", "?"),
    }
    (out / "build.json").write_text(json.dumps(meta, indent=2))
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
