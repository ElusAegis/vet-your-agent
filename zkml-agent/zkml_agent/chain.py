"""Minimal ABIs and helpers for the guard zkML contracts (guard: src/zkml, src/GuardAccount.sol)."""

from __future__ import annotations

import json
import urllib.request

from eth_abi import encode
from web3 import Web3

INTENT = {
    "type": "tuple",
    "components": [
        {"name": "target", "type": "address"},
        {"name": "value", "type": "uint256"},
        {"name": "data", "type": "bytes"},
        {"name": "gasLimit", "type": "uint64"},
        {"name": "slot", "type": "uint64"},
        {"name": "notBefore", "type": "uint64"},
        {"name": "deadline", "type": "uint64"},
        {"name": "inputCommitment", "type": "bytes32"},
    ],
}


def _fn(name, inputs, outputs=(), mut="view"):
    def p(t, n=""):
        return dict(t, name=n) if isinstance(t, dict) else {"name": n, "type": t}

    return {
        "type": "function",
        "name": name,
        "stateMutability": mut,
        "inputs": [p(t, f"a{i}") for i, t in enumerate(inputs)],
        "outputs": [p(t, f"o{i}") for i, t in enumerate(outputs)],
    }


ACCOUNT_ABI = [
    _fn("nextSlot", [], ["uint64"]),
    _fn("executeAgent", [INTENT, "bytes"], ["bytes"], "nonpayable"),
    _fn("recordNoAction", ["uint64", "uint64", "uint64", "bytes32", "bytes"], [], "nonpayable"),
]
ZKML_ABI = [
    _fn("currentAnchor", ["address"], ["uint64"]),
    _fn("slotInputs", ["address"], ["uint64", "uint64", "bytes32", "uint256", "bool", "uint256[]", "int256[]"]),
    _fn("expectedIntent", ["address", "uint64", "int256[3]"], ["uint8", INTENT]),
    _fn("window", [], ["uint16"]),
]
BEACON_ABI = [
    _fn("submit", ["uint64", "bytes"], ["bytes32"], "nonpayable"),
    _fn("hasRound", ["uint64"], ["bool"]),
    _fn("roundTime", ["uint64"], ["uint64"]),
    _fn("roundAt", ["uint256"], ["uint64"]),
]
FEED_ABI = [
    _fn("push", ["uint192"], [], "nonpayable"),
    _fn("count", [], ["uint256"]),
    _fn("price", ["uint256"], ["uint256"]),
]
SETPRICE_ABI = [_fn("setPrice", ["address", "uint256"], [], "nonpayable")]


def connect(rpc: str) -> Web3:
    w3 = Web3(Web3.HTTPProvider(rpc, request_kwargs={"proxies": {"http": "", "https": ""}}))
    if not w3.is_connected():
        raise SystemExit(f"no RPC at {rpc}")
    return w3


def contracts(w3: Web3, dep: dict) -> dict:
    c = lambda a, abi: w3.eth.contract(address=Web3.to_checksum_address(a), abi=abi)  # noqa: E731
    return {
        "account": c(dep["account"], ACCOUNT_ABI),
        "zkml": c(dep["zkmlVerifier"], ZKML_ABI),
        "beacon": c(dep["beacon"], BEACON_ABI),
        "feed": c(dep["feed"], FEED_ABI),
        "dex": c(dep["dex"], SETPRICE_ABI),
        "oracle": c(dep["oracle"], SETPRICE_ABI),
    }


def send(w3: Web3, acct, fn, gas: int | None = None) -> dict:
    """Sign and send a contract call from a local key; returns the receipt (raises on revert)."""
    tx = fn.build_transaction(
        {"from": acct.address, "nonce": w3.eth.get_transaction_count(acct.address, "pending"), "chainId": w3.eth.chain_id}
    )
    # 25% over the estimate: the estimate runs on the latest block, and state the call reads can grow before
    # inclusion (the feed gains rounds every block, so its binary search costs a little more).
    tx["gas"] = gas or int(tx["gas"] * 1.25)
    signed = acct.sign_transaction(tx)
    h = w3.eth.send_raw_transaction(signed.raw_transaction)
    r = w3.eth.wait_for_transaction_receipt(h, timeout=60, poll_latency=0.2)
    if r["status"] != 1:
        raise RuntimeError(f"transaction {h.hex()} reverted")
    return r


def send_all(w3: Web3, acct, fns: list) -> None:
    """Send several calls with consecutive nonces (one block at most), then wait for all; raise on any revert."""
    nonce = w3.eth.get_transaction_count(acct.address, "pending")
    hs = []
    for i, fn in enumerate(fns):
        tx = fn.build_transaction({"from": acct.address, "nonce": nonce + i, "chainId": w3.eth.chain_id, "gas": 200_000})
        hs.append(w3.eth.send_raw_transaction(acct.sign_transaction(tx).raw_transaction))
    for h in hs:
        if w3.eth.wait_for_transaction_receipt(h, timeout=60, poll_latency=0.2)["status"] != 1:
            raise RuntimeError(f"transaction {h.hex()} reverted")


def evidence(proof_hex: str, logits: list[int]) -> bytes:
    return encode(["bytes", "int256[3]"], [bytes.fromhex(proof_hex.removeprefix("0x")), logits])


def drand_round(url: str, r: int) -> dict:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(f"{url.rstrip('/')}/public/{r}", timeout=5) as resp:
        return json.loads(resp.read())
