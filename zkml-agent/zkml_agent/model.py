"""The zkML agent's policy: a small MLP over the slot's price window.

Inputs are integer basis-point returns of the last WINDOW feed rounds, computed with the same integer arithmetic
as the on-chain verifier (`features_bps`). The circuit's input scale is INPUT_SCALE, so the float fed to the
model is bps / 2**INPUT_SCALE and EZKL quantises it back to exactly `bps`: the public instances are the on-chain
integers, bit for bit.

Outputs are three logits for (SELL, HOLD, BUY). The verifier contract, not the model, turns logits into an
action with the drand beacon (see docs in the guard repo, `ZkmlVerifier`).
"""

from __future__ import annotations

import numpy as np

WINDOW = 16  # returns; the verifier reads WINDOW + 1 feed rounds
INPUT_SCALE = 7  # fixed-point bits of the circuit's inputs; one input unit = 1 bp
HIDDEN = 16
LOGROWS = 12  # circuit rows 2^LOGROWS
ACTIONS = ("SELL", "HOLD", "BUY")
BPS_CLAMP = 2**15 - 1  # |return| is clamped so that instances stay small (also on chain)


def features_bps(prices: list[int]) -> list[int]:
    """Integer bps returns, oldest first: r_i = trunc((p_{i+1} - p_i) * 10_000 / p_i), clamped.

    Matches Solidity's signed division (truncation toward zero).
    """
    if len(prices) != WINDOW + 1:
        raise ValueError(f"need {WINDOW + 1} prices, got {len(prices)}")
    out = []
    for a, b in zip(prices[:-1], prices[1:]):
        if a <= 0:
            raise ValueError("non-positive price")
        num = (b - a) * 10_000
        q = abs(num) // a
        r = q if num >= 0 else -q
        out.append(max(-BPS_CLAMP, min(BPS_CLAMP, r)))
    return out


def to_model_input(bps: list[int]) -> list[float]:
    return [x / 2**INPUT_SCALE for x in bps]


def build_torch():
    import torch.nn as nn

    return nn.Sequential(nn.Linear(WINDOW, HIDDEN), nn.ReLU(), nn.Linear(HIDDEN, 3))


def synthetic_dataset(n: int, seed: int = 0):
    """Momentum-with-mean-reversion toy market. Label: BUY on strong recent momentum, SELL on strong negative
    momentum, HOLD otherwise; 10% label noise so the policy is not a hard-coded rule."""
    rng = np.random.default_rng(seed)
    vol = rng.uniform(20, 150, size=(n, 1))
    drift = rng.normal(0, 25, size=(n, 1))
    r = rng.normal(0, 1, size=(n, WINDOW)) * vol + drift
    r = np.clip(np.round(r), -BPS_CLAMP, BPS_CLAMP)
    recent = r[:, -6:].mean(axis=1) + 0.3 * r[:, :-6].mean(axis=1)
    y = np.where(recent > 20, 2, np.where(recent < -20, 0, 1))
    flip = rng.random(n) < 0.1
    y[flip] = rng.integers(0, 3, size=flip.sum())
    return (r / 2**INPUT_SCALE).astype(np.float32), y.astype(np.int64)


def train(seed: int = 0, epochs: int = 60):
    import torch
    import torch.nn as nn

    torch.manual_seed(seed)
    x, y = synthetic_dataset(20_000, seed)
    xt, yt = torch.from_numpy(x), torch.from_numpy(y)
    m = build_torch()
    opt = torch.optim.Adam(m.parameters(), lr=3e-3)
    for _ in range(epochs):
        perm = torch.randperm(len(xt))
        for i in range(0, len(xt), 512):
            idx = perm[i : i + 512]
            opt.zero_grad()
            loss = nn.functional.cross_entropy(m(xt[idx]), yt[idx])
            loss.backward()
            opt.step()
    with torch.no_grad():
        xv, yv = synthetic_dataset(4_000, seed + 1)
        acc = (m(torch.from_numpy(xv)).argmax(1).numpy() == yv).mean()
    return m, float(acc)
