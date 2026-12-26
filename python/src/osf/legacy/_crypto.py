# OSF (Orbital State Function)
# Copyright (c) 2026 Winner Brothers Group. All rights reserved.
# Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
# PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
# Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
# requires a separate commercial license. See LICENSE-COMMERCIAL.md.
# https://github.com/winnerbrothers/osf

"""Hash helpers for the 0.1.0 tag."""
from __future__ import annotations

import hashlib
import hmac as _hmac
import os


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def sha256_hex_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_sign(key: bytes, data: str) -> str:
    """HMAC-SHA-256, hex. Matches planet-core hmacSign."""
    return _hmac.new(key, data.encode("utf-8"), hashlib.sha256).hexdigest()


def hmac_verify(key: bytes, data: str, signature_hex: str) -> bool:
    """Constant-time HMAC verification."""
    expected = hmac_sign(key, data)
    return _hmac.compare_digest(expected, signature_hex)


def random_nonce(byte_length: int = 32) -> str:
    """CSPRNG nonce as hex (os.urandom)."""
    return os.urandom(byte_length).hex()


def hex_to_bytes(h: str) -> bytes:
    return bytes.fromhex(h)
