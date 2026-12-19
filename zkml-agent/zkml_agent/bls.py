"""drand quicknet points <-> EIP-2537 encodings (for DrandBeacon.submit and its constructor)."""

from __future__ import annotations

from py_ecc.bls.point_compression import decompress_G1, decompress_G2
from py_ecc.optimized_bls12_381 import normalize


def _fp(v: int) -> bytes:
    return int(v).to_bytes(64, "big")


def g1_uncompressed(sig_hex: str) -> bytes:
    """48-byte compressed G1 (drand signature) -> 128-byte EIP-2537 point."""
    raw = bytes.fromhex(sig_hex.removeprefix("0x"))
    if len(raw) != 48:
        raise ValueError("G1 signature must be 48 bytes")
    x, y = normalize(decompress_G1(int.from_bytes(raw, "big")))
    return _fp(x.n) + _fp(y.n)


def g2_uncompressed(pk_hex: str) -> bytes:
    """96-byte compressed G2 (drand public key, c1 then c0) -> 256-byte EIP-2537 point (x.c0, x.c1, y.c0, y.c1)."""
    raw = bytes.fromhex(pk_hex.removeprefix("0x"))
    if len(raw) != 96:
        raise ValueError("G2 public key must be 96 bytes")
    x, y = normalize(decompress_G2((int.from_bytes(raw[:48], "big"), int.from_bytes(raw[48:], "big"))))
    return _fp(x.coeffs[0]) + _fp(x.coeffs[1]) + _fp(y.coeffs[0]) + _fp(y.coeffs[1])
