#!/usr/bin/env python3
"""Per-configuration overhead table from automated-benchmarks JSONL (stdlib only).

    python3 experiments/overhead.py experiments/results/<name> > summary.md

Groups successful runs by (prover, network setting, rounds) and reports mean
setup time, mean time per round and total (setup + rounds; the final
notarisation / presentation step is not part of `total_duration_ms`), with the
per-round overhead relative to the direct prover in the same results folder.
"""
import json
import statistics as st
import sys
from collections import defaultdict
from pathlib import Path


def load(root: Path):
    for f in sorted(root.glob("*/*.jsonl")):
        for line in f.read_text().splitlines():
            if line.strip():
                yield f.parent.name, json.loads(line)


def main() -> None:
    root = Path(sys.argv[1])
    groups = defaultdict(list)
    for setting, rec in load(root):
        if not rec.get("success"):
            continue
        prover = next(iter(rec["prover"]))
        key = (prover, "-" if prover == "Direct" else setting, rec["benchmark"]["max_rounds"])
        groups[key].append(rec["results"])

    def round_ms(results):
        return [r["duration_ms"] for res in results for r in res["rounds"]]

    direct = [r for (p, _, _), v in groups.items() if p == "Direct" for r in round_ms(v)]
    direct_round = st.mean(direct) if direct else None

    print(f"# Overhead summary: {root.name}\n")
    print("| prover | MPC setting | rounds | runs | setup ms | ms / round | total ms | round overhead vs direct |")
    print("|---|---|---:|---:|---:|---:|---:|---:|")
    for (prover, setting, rounds), res in sorted(groups.items()):
        setup = st.mean(r["setup_time_ms"] for r in res)
        per_round = st.mean(round_ms(res)) if round_ms(res) else float("nan")
        total = st.mean(r["total_duration_ms"] for r in res)
        over = (
            f"{(per_round / direct_round - 1) * 100:+.0f}%"
            if direct_round and prover != "Direct"
            else "-"
        )
        print(f"| {prover} | {setting} | {rounds} | {len(res)} | {setup:.0f} | {per_round:.0f} | {total:.0f} | {over} |")


if __name__ == "__main__":
    main()
