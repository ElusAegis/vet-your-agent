#!/usr/bin/env python3
"""The commitment and the value of guard docs/SESSIONS.md section 2, from its text and hashlib alone: the expected values
of the unit test in cli/src/tlsn/commit.rs."""
from hashlib import sha256

tag = lambda t: t.encode().ljust(16, b"\0")
be = lambda n, size: n.to_bytes(size, "big")

salt, client_random, server_random, server_key = b"\x11" * 32, b"\x22" * 32, b"\x33" * 32, b"\x04" + b"\x44" * 64
randomness, chain_id, session_log, question, account, step = b"\x55" * 32, 31337, b"\x5e" * 20, 2**200 + 7, b"\xa1" * 20, 3

c = sha256(tag("GUARD-COMMIT-v1") + salt + client_random + server_random + server_key).digest()[:22] + bytes(10)
v = sha256(
    tag("GUARD-VALUE-v1") + randomness + be(chain_id, 32) + session_log + be(question, 32) + account + be(step, 4) + c + salt
).digest()
print("commitment", "0x" + c.hex())
print("value     ", "0x" + v.hex())
print("question  ", question)
