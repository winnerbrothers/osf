# OSF (Orbital State Function)
# Copyright (c) 2026 Winner Brothers Group. All rights reserved.
# Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
# PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
# Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
# requires a separate commercial license. See LICENSE-COMMERCIAL.md.
# https://github.com/winnerbrothers/osf

"""Create a shared key between two devices that have never met — no server or factory learns it.

Commit-then-reveal X25519 (+ ML-KEM-768) with a short code both people compare (as Bluetooth
numeric comparison or ZRTP do). An active attacker without luck of 1 in 1,000,000 is detected,
PROVIDED the two people really compare the 6 digits over a channel the attacker cannot fake, and every attempt is started by them.
An attacker in the middle learns the code of an attempt before the people see it and can break the attempt off. A device that
answered one attempt after the other by itself would give the attacker as many tries as needed: make a `Pairing` only when a
person asks for it, one at a time, and show the person every attempt that does not finish.

    a, b = Pairing("a"), Pairing("b")
    m1 = a.start(); m2 = b.reply(m1); m3 = a.reveal(m2); m4 = b.finish(m3); a.complete(m4)
    a.code == b.code        # people compare; then
    key = a.confirm()       # same key on both sides
"""
from __future__ import annotations

import hashlib
import json
import os
import time

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from .core import Key, OsfError, Rejected, _hmac, ct_equal, now_ms, parse_t
from .link import CLASSIC, HAVE_MLKEM, HYBRID

if HAVE_MLKEM:
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey


PAIRING_S = 120                                          # the whole exchange must be done within this time


class Pairing:
    """Role "a" starts. B sends its fresh values before A reveals, so neither side can steer the code."""

    def __init__(self, role: str, *, suite: str = HYBRID if HAVE_MLKEM else CLASSIC):
        if role not in ("a", "b"):
            raise ValueError("role is 'a' or 'b'")
        if suite not in (CLASSIC, HYBRID):
            raise ValueError("unknown suite")
        if suite == HYBRID and not HAVE_MLKEM:
            raise OsfError("ML-KEM needs a newer `cryptography` package")
        self.role, self.suite, self._x, self._st = role, suite, X25519PrivateKey.generate(), 0
        self.code, self._end = None, time.monotonic() + PAIRING_S

    def _need(self, role, st):
        if self.role != role or self._st != st:
            raise OsfError("wrong step order")
        if time.monotonic() > self._end:
            self._st = -1
            raise Rejected("the pairing took too long")

    def start(self) -> bytes:
        self._need("a", 0)
        pk = self._x.public_key().public_bytes_raw()
        if self.suite == HYBRID:
            self._kem = MLKEM768PrivateKey.generate()
            pk += self._kem.public_key().public_bytes_raw()
        self._ra = json.dumps([self.suite, now_ms(), os.urandom(32).hex(), pk.hex()])
        self._st = 1
        return json.dumps({"commit": hashlib.sha256(b"osf pair commit" + self._ra.encode()).hexdigest()}).encode()

    def reply(self, m1: bytes) -> bytes:
        self._need("b", 0)
        try:
            self._commit = json.loads(m1)["commit"]
        except (ValueError, KeyError, TypeError, RecursionError):
            raise Rejected("malformed") from None
        self._rb = json.dumps([os.urandom(32).hex(), self._x.public_key().public_bytes_raw().hex()])
        self._st = 1
        return self._rb.encode()

    def reveal(self, m2: bytes) -> bytes:
        self._need("a", 1)
        try:
            self._rb = m2.decode()
            self._ss = self._x.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(json.loads(self._rb)[1])))
        except (ValueError, IndexError, TypeError, KeyError, RecursionError):
            raise Rejected("malformed") from None
        self._st = 2
        return self._ra.encode()

    def finish(self, m3: bytes) -> bytes:
        """Returns the last message, for A's `complete`: ML-KEM ciphertext (if any) and key confirmation."""
        self._need("b", 1)
        try:
            self._ra = m3.decode()
            if not ct_equal(self._commit, hashlib.sha256(b"osf pair commit" + m3).hexdigest()):
                raise Rejected("commitment does not match")
            suite, t, _r, pk = ra = json.loads(self._ra)
            if type(ra) is not list or type(t) is not int:
                raise ValueError
            parse_t(str(t))
            pk = bytes.fromhex(pk)
            if suite != self.suite:
                raise Rejected("different suite")
            self._ss, ct = self._x.exchange(X25519PublicKey.from_public_bytes(pk[:32])), b""
            if suite == HYBRID:
                k, ct = MLKEM768PublicKey.from_public_bytes(pk[32:]).encapsulate()
                self._ss += k
        except (ValueError, TypeError, RecursionError):
            raise Rejected("malformed") from None
        self._done(ct.hex())
        return f"{ct.hex()}.{self._check}".encode()

    def complete(self, m4: bytes) -> None:
        self._need("a", 2)
        try:
            ct, check = m4.decode().split(".")
            if self.suite == HYBRID:
                self._ss += self._kem.decapsulate(bytes.fromhex(ct))
        except (ValueError, AttributeError):
            raise Rejected("malformed") from None
        self._done(ct)
        if not ct_equal(check, self._check):
            self._st, self.code, self._key = -1, None, None
            raise Rejected("the two sides have different keys")

    def _done(self, ct: str):
        prk = _hmac(hashlib.sha256(f"osf pair|{self._ra}|{self._rb}|{ct}".encode()).digest(), self._ss)
        self._key = Key(parse_t(str(json.loads(self._ra)[1])), _hmac(prk, b"osf pair key\1"))
        self._check = _hmac(prk, b"osf pair check\1").hex()
        # The ciphertext is left out of the code on purpose: B picks it last and could search for a match.
        # The code covers fresh randomness of both sides that was fixed before either saw the other's.
        code = hashlib.sha256(f"osf pair code|{self._ra}|{self._rb}".encode()).digest()
        self.code = f"{int.from_bytes(code[:8], 'big') % 1_000_000:06d}"
        self._st = 3

    def confirm(self) -> str:
        """Call only after both people confirmed that the codes are equal."""
        if self._st != 3:
            raise OsfError("pairing not finished")
        return self._key.text()
