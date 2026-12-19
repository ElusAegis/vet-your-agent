"""zkml-agent: a GUARD agent whose every decision is a zkML proof checked on chain.

    python -m zkml_agent.cli build OUT_DIR                      circuit, keys, Halo2Verifier.sol
    python -m zkml_agent.cli market --rpc .. --deployment ..    stand-in market: pushes a random-walk price feed
    python -m zkml_agent.cli run --rpc .. --deployment .. --build OUT_DIR --drand URL [--slots N]
    python -m zkml_agent.cli bench OUT_DIR [--n 50]             proving-time benchmark (set ZKML_MACHINE)

`run` needs no special key: beacon submission and execution are permissionless, so the "host" here is any
party with the public circuit (SUBMITTER_PK pays gas). Per slot it prints one JSON line with its timings.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
from pathlib import Path

from eth_account import Account

from . import chain
from .bls import g1_uncompressed
from .model import ACTIONS, WINDOW


def _wait_chain_after(w3, t: int, poll: float = 0.25) -> None:
    while w3.eth.get_block("latest")["timestamp"] <= t:
        time.sleep(poll)


def cmd_run(a) -> None:
    from .prover import prove

    w3 = chain.connect(a.rpc)
    dep = json.loads(Path(a.deployment).read_text())
    c = chain.contracts(w3, dep)
    me = Account.from_key(os.environ["SUBMITTER_PK"])
    acct = dep["account"]
    machine = os.environ.get("ZKML_MACHINE", "unlabelled")
    done = 0
    while done < a.slots:
        rec: dict = {"machine": machine}
        t_start = time.time()
        slot = c["account"].functions.nextSlot().call()
        # The live anchor is fixed by the previous anchor (or activation), not by us.
        rnd = c["zkml"].functions.currentAnchor(acct).call()
        T = c["beacon"].functions.roundTime(rnd).call()
        rec.update(slot=slot, round=rnd, anchor_time=T)
        # The decision is unknowable until T: wait for the round.
        while time.time() < T + 0.2:
            time.sleep(0.1)
        t_round = time.time()
        while True:
            try:
                b = chain.drand_round(a.drand, rnd)
                break
            except Exception:  # noqa: BLE001  (404 until published)
                time.sleep(0.2)
        rec["drand_fetch_s"] = round(time.time() - t_round, 3)
        if not c["beacon"].functions.hasRound(rnd).call():
            _wait_chain_after(w3, T - 1)  # gas estimation runs on the latest block: it must be at or after T
            t0 = time.time()
            try:
                r = chain.send(w3, me, c["beacon"].functions.submit(rnd, g1_uncompressed(b["signature"])))
                rec["beacon_submit_s"] = round(time.time() - t0, 3)
                rec["beacon_submit_gas"] = r["gasUsed"]
            except Exception:  # noqa: BLE001  someone else submitted it first: fine
                if not c["beacon"].functions.hasRound(rnd).call():
                    raise
        _wait_chain_after(w3, T)
        if c["zkml"].functions.currentAnchor(acct).call() != rnd:
            print(json.dumps(dict(rec, skipped="anchor window closed before submission")), flush=True)
            continue
        _, _, rand, k, stale, prices, bps = c["zkml"].functions.slotInputs(acct).call()
        if stale:
            logits, proof_hex = [0, 0, 0], "0x"
            rec.update(feed_round=k, stale=True)
        else:
            p = prove(Path(a.build), list(prices))
            if p.bps != list(bps):
                sys.exit(f"slot {slot}: local features {p.bps} differ from the chain's {list(bps)}")
            logits, proof_hex = p.logits, p.proof_hex
            rec.update(feed_round=k, witness_s=round(p.witness_s, 3), prove_s=round(p.prove_s, 3),
                       local_verify_s=round(p.verify_s, 3), logits=p.logits, proof_bytes=len(p.proof_hex) // 2 - 1)
        action, intent = c["zkml"].functions.expectedIntent(acct, slot, logits).call()
        ev = chain.evidence(proof_hex, logits)
        if w3.eth.get_block("latest")["timestamp"] >= intent[6]:  # chain time, as the account checks it
            print(json.dumps(dict(rec, skipped="deadline passed")), flush=True)
            continue
        t0 = time.time()
        try:
            if action == 1:
                fn = c["account"].functions.recordNoAction(slot, intent[5], intent[6], intent[7], ev)
            else:
                fn = c["account"].functions.executeAgent(tuple(intent), ev)
            r = chain.send(w3, me, fn)
        except Exception as e:  # noqa: BLE001  another submitter landed it, or the swap reverted
            if c["account"].functions.nextSlot().call() > slot:
                print(json.dumps(dict(rec, action=ACTIONS[action], landed_by="someone else")), flush=True)
                done += 1
                continue
            print(json.dumps(dict(rec, action=ACTIONS[action], error=str(e)[:200])), flush=True)
            time.sleep(1)
            continue
        rec.update(action=ACTIONS[action], submit_s=round(time.time() - t0, 3), outcome_gas=r["gasUsed"],
                   tx=r["transactionHash"].hex(), after_anchor_s=round(time.time() - T, 3),
                   slot_total_s=round(time.time() - t_start, 3), randomness=rand.hex())
        print(json.dumps(rec), flush=True)
        done += 1


def cmd_market(a) -> None:
    """Stand-in market: a random walk with regime switches (trend up, trend down, chop), pushed every PERIOD s to
    the feed, the dex and the oracle (all owned by MARKET_PK in the demo)."""
    w3 = chain.connect(a.rpc)
    dep = json.loads(Path(a.deployment).read_text())
    c = chain.contracts(w3, dep)
    me = Account.from_key(os.environ["MARKET_PK"])
    rng = random.Random(a.seed)
    price = a.start
    weth = dep["weth"]

    def push(p: int) -> None:
        chain.send_all(w3, me, [c["feed"].functions.push(p), c["dex"].functions.setPrice(weth, p * 10**10),
                                c["oracle"].functions.setPrice(weth, p * 10**10)])

    if c["feed"].functions.count().call() <= WINDOW:
        chain.send_all(w3, me, [c["feed"].functions.push(price) for _ in range(WINDOW + 1)])
    print(json.dumps({"seeded": c["feed"].functions.count().call()}), flush=True)
    regime, left = 0, 0
    n = 0
    while a.steps == 0 or n < a.steps:
        if left == 0:
            regime, left = rng.choice([60, -60, 0]), rng.randint(6, 14)
        step_bps = regime + rng.gauss(0, 35)
        price = max(1, int(price * (10_000 + step_bps) / 10_000))
        push(price)
        left -= 1
        n += 1
        time.sleep(a.period)


def cmd_bench(a) -> None:
    """Proving-time benchmark on random windows: median and p95 of witness, prove and local verify."""
    import statistics

    from .prover import prove

    rng = random.Random(a.seed)
    rows = []
    for _ in range(a.n):
        p0 = 2000 * 10**8
        prices = [p0]
        for _ in range(WINDOW):
            prices.append(max(1, int(prices[-1] * (10_000 + rng.gauss(0, 80)) / 10_000)))
        pr = prove(Path(a.build), prices)
        rows.append((pr.witness_s, pr.prove_s, pr.verify_s))

    def stats(xs):
        xs = sorted(xs)
        return {"median_ms": round(statistics.median(xs) * 1000, 1), "p95_ms": round(xs[int(0.95 * (len(xs) - 1))] * 1000, 1)}

    build = json.loads((Path(a.build) / "build.json").read_text())
    out = {
        "machine": os.environ.get("ZKML_MACHINE", "unlabelled"),
        "n": a.n,
        "witness": stats([r[0] for r in rows]),
        "prove": stats([r[1] for r in rows]),
        "verify_local": stats([r[2] for r in rows]),
        "logrows": build["logrows"],
        "build_timings_s": build["timings"],
        "build_machine": build["machine"],
        "pk_bytes": (Path(a.build) / "pk.key").stat().st_size,
        "vk_bytes": (Path(a.build) / "vk.key").stat().st_size,
    }
    print(json.dumps(out), flush=True)


def main() -> None:
    ap = argparse.ArgumentParser(prog="zkml-agent")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("out")
    b.add_argument("--seed", type=int, default=0)
    r = sub.add_parser("run")
    r.add_argument("--rpc", default="http://127.0.0.1:8545")
    r.add_argument("--deployment", required=True)
    r.add_argument("--build", required=True)
    r.add_argument("--drand", required=True)
    r.add_argument("--slots", type=int, default=3)
    m = sub.add_parser("market")
    m.add_argument("--rpc", default="http://127.0.0.1:8545")
    m.add_argument("--deployment", required=True)
    m.add_argument("--period", type=float, default=2.0)
    m.add_argument("--start", type=int, default=2000 * 10**8)
    m.add_argument("--seed", type=int, default=1)
    m.add_argument("--steps", type=int, default=0)
    be = sub.add_parser("bench")
    be.add_argument("build")
    be.add_argument("--n", type=int, default=50)
    be.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    if a.cmd == "build":
        sys.argv = ["build", a.out, "--seed", str(a.seed)]
        from .build import main as build_main

        build_main()
    elif a.cmd == "run":
        cmd_run(a)
    elif a.cmd == "bench":
        cmd_bench(a)
    else:
        cmd_market(a)


if __name__ == "__main__":
    main()
