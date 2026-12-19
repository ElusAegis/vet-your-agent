"""Write the Solidity test vectors for guard's test/zkml (dev tool).

    python -m zkml_agent.vectors BUILD_DIR OTHER_MODEL_BUILD_DIR DRAND_URL OUT.json

Price scenarios are fixed integer series (8 decimals); each gets proofs for its last two windows, so a test can
show that a proof over the previous window (a host picking an older, more favourable feed state) is refused.
"""

from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

from .bls import g1_uncompressed, g2_uncompressed
from .model import WINDOW
from .prover import prove

N = WINDOW + 2
FIRST_ROUND = 1005  # test/zkml/ZkmlVerifier.t.sol FIRST_ROUND


def scenarios() -> dict[str, list[int]]:
    base = 2000 * 10**8
    up, down, flat = [base], [base], []
    for i in range(1, N):
        up.append(up[-1] * (10_000 + 80 + (i % 3) * 10) // 10_000)
        down.append(down[-1] * (10_000 - 80 - (i % 3) * 10) // 10_000)
    for i in range(N):
        flat.append(base + (15 if i % 2 else -15) * 10**8 // 100)
    # momentum that turns: up all window, then one sharp drop in the last round
    turn = list(up[: N - 1])
    turn.append(turn[-1] * (10_000 - 600) // 10_000)
    return {"up": up, "down": down, "flat": flat, "turn": turn}


def _get(url: str) -> dict:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=5) as r:
        return json.loads(r.read())


def main() -> None:
    build, other, drand, out = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3].rstrip("/"), Path(sys.argv[4])
    info = _get(drand + "/info")
    rounds = []
    for r in range(FIRST_ROUND, FIRST_ROUND + 6):
        b = _get(f"{drand}/public/{r}")
        rounds.append({"round": r, "sig": "0x" + g1_uncompressed(b["signature"]).hex(), "randomness": "0x" + b["randomness"]})
    v = {
        "drand": {
            "publicKey": "0x" + g2_uncompressed(info["public_key"]).hex(),
            "genesis": info["genesis_time"],
            "period": info["period"],
            "rounds": rounds,
        },
        "scenarios": {},
    }
    for name, prices in scenarios().items():
        cur = prove(build, prices[1:])
        prev = prove(build, prices[:-1])
        v["scenarios"][name] = {
            "prices": prices,
            "logits": cur.logits,
            "proof": cur.proof_hex,
            "prevLogits": prev.logits,
            "prevProof": prev.proof_hex,
        }
        print(name, cur.bps[-3:], cur.logits)
    o = prove(other, scenarios()["up"][1:])
    v["otherModel"] = {"logits": o.logits, "proof": o.proof_hex}
    out.write_text(json.dumps(v, indent=1))


if __name__ == "__main__":
    main()
