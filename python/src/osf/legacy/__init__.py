"""The tag of package 0.1.0, kept so that the public challenge and old data can still be checked. Not for new work.

It computes the state in floating point, so different platforms disagree on roughly 0.015 % of tags.
"""
from .key import Key, keygen


def state_hash(key: Key, timestamp_ms: int, nonce=None) -> str:
    return key.state_hash(timestamp_ms, nonce)
