# OSF (Orbital State Function)
# Copyright (c) 2026 Winner Brothers Group. All rights reserved.
# Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
# PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
# Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
# requires a separate commercial license. See LICENSE-COMMERCIAL.md.
# https://github.com/winnerbrothers/osf

"""Core: key, planet state, tag, sign/verify. Spec: spec/OSF.md."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import time
from typing import NamedTuple, Optional, Union

LABEL = "OSF"
M64 = (1 << 64) - 1
KEY_PREFIX = "osfk_"
_DOMAIN = re.compile(r"[a-z0-9_-]{1,32}\Z")
_NONCE = re.compile(r"[A-Za-z0-9_-]{0,128}\Z")
_DEC = re.compile(r"(0|[1-9][0-9]{0,15})\Z")
MAX_T = (1 << 53) - 1


def span(ms):
    """A time in milliseconds. NaN would switch a limit off."""
    if not 0 <= ms <= MAX_T:
        raise ValueError("a time has 0 to 2^53-1 milliseconds")
    return ms

Data = Union[str, bytes, bytearray, memoryview]


class OsfError(Exception):
    """Base class. Anything the library refuses raises a subclass of this."""


class InvalidKey(OsfError):
    pass


class Rejected(OsfError):
    """Data failed authentication, was altered, expired or replayed. `reason` is for logs."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def now_ms() -> int:
    return time.time_ns() // 1_000_000


def to_bytes(d: Data) -> bytes:
    return d.encode("utf-8") if isinstance(d, str) else bytes(d)


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


_B64U = re.compile(r"[A-Za-z0-9_-]*\Z")


def unb64u(s: str) -> bytes:
    if not isinstance(s, str) or not _B64U.match(s) or len(s) % 4 == 1:
        raise Rejected("malformed")
    b = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64u(b) != s:                       # exactly one accepted encoding per value
        raise Rejected("malformed")
    return b


def parse_t(s: str) -> int:
    if not isinstance(s, str) or not _DEC.match(s) or int(s) > MAX_T:
        raise Rejected("malformed")
    return int(s)


def _hmac(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def ct_equal(a: str, b: str) -> bool:
    return isinstance(a, str) and isinstance(b, str) and hmac.compare_digest(a.encode(), b.encode())


class State(NamedTuple):
    """Planet state in the patent's coordinates; phases are 64-bit fractions of a turn."""
    t: int
    lon: int
    lat: int
    az: int

    def canonical(self) -> str:
        return f"{LABEL}|state|{self.t}|{self.lon:016x}|{self.lat:016x}|{self.az:016x}"

    def degrees(self):
        return tuple(x / 2**64 * 360.0 for x in (self.lon, self.lat, self.az))


class Planet(NamedTuple):
    t0: int
    lon: int
    lat: int
    az: int
    wh: int
    wv: int

    def at(self, t: int) -> State:
        dt = t - self.t0
        return State(t, (self.lon + self.wh * dt) & M64, (self.lat + self.wv * dt) & M64, self.az)


class Key:
    """A shared secret key. Text form ``osfk_...`` — store it like a password.

    The secret is only used through :meth:`mac`, so a subclass can keep it in hardware
    (see :mod:`osf.hsm`).
    """

    __slots__ = ("t0", "_seed", "_planets")

    def __init__(self, t0: int, seed: Optional[bytes]):
        if not 0 <= t0 <= MAX_T:
            raise InvalidKey("creation time out of range")
        if seed is not None and len(seed) != 32:
            raise InvalidKey("seed must be 32 bytes")
        self.t0, self._seed, self._planets = t0, seed, {}

    @classmethod
    def new(cls) -> "Key":
        return cls(now_ms(), os.urandom(32))

    @classmethod
    def parse(cls, text: str) -> "Key":
        try:
            if not text.startswith(KEY_PREFIX):
                raise ValueError
            raw = unb64u(text[len(KEY_PREFIX):])
            if len(raw) != 40:
                raise ValueError
        except (ValueError, AttributeError, Rejected):
            raise InvalidKey("not an osfk_ key") from None
        return cls(int.from_bytes(raw[:8], "big"), raw[8:])

    def text(self) -> str:
        if self._seed is None:
            raise InvalidKey("this key is held in hardware and cannot be exported")
        return KEY_PREFIX + b64u(self.t0.to_bytes(8, "big") + self._seed)

    def mac(self, msg: bytes) -> bytes:
        """HMAC-SHA-256 under the seed — the only operation that touches the secret."""
        return _hmac(self._seed, msg)

    def fingerprint(self) -> str:
        """Safe to show or log."""
        return self.mac(f"{LABEL}|fingerprint".encode()).hex()[:16]

    def planet(self, dev: str = "") -> Planet:
        p = self._planets.get(dev)
        if p is None:
            a = self.mac(f"{LABEL}|planet|position|{self.t0}|{dev}".encode())
            r = self.mac(f"{LABEL}|planet|rotation|{self.t0}|{dev}".encode())
            u = lambda b, i: int.from_bytes(b[i:i + 8], "big")
            p = Planet(self.t0, u(a, 0), u(a, 8), u(a, 16), u(r, 0) | 1, u(r, 8) | 1)
            if len(self._planets) < 64:
                self._planets[dev] = p
        return p

    def state_key(self, t: int) -> bytes:
        return self.mac(self.planet().at(t).canonical().encode())

    def __repr__(self) -> str:             # never leak the secret through logs
        return f"<osf.Key {self.fingerprint()}>"

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError("osf.Key is not picklable; use key.text()")


KeyLike = Union[Key, str]


def as_key(k: KeyLike) -> Key:
    return k if isinstance(k, Key) else Key.parse(k)


def new_key() -> str:
    """Create a new secret key (text)."""
    return Key.new().text()


def new_nonce(n: int = 16) -> str:
    return os.urandom(n).hex()


def tag(key: KeyLike, t: int, nonce: str, domain: str = "auth", aad: Data = "") -> str:
    if not _DOMAIN.match(domain):
        raise ValueError("domain must match [a-z0-9_-]{1,32}")
    if not _NONCE.match(nonce):
        raise ValueError("nonce must match [A-Za-z0-9_-]{0,128}")
    if not 0 <= t <= MAX_T:
        raise ValueError("time out of range")
    msg = f"{LABEL}|tag|{domain}|{t}|{nonce}|".encode() + to_bytes(aad)
    return _hmac(as_key(key).state_key(t), msg).hex()


def verify_tag(key: KeyLike, t: int, nonce: str, candidate: str, domain: str = "auth", aad: Data = "") -> bool:
    try:
        return ct_equal(tag(key, t, nonce, domain, aad), candidate)
    except ValueError:
        return False


def sign(key: KeyLike, data: Data, purpose: str = "data", *, now: Optional[int] = None) -> str:
    """Authenticate `data`. Returns a short token to store or send next to it."""
    t, n = now_ms() if now is None else now, new_nonce()
    return f"osfs.{t}.{n}.{tag(key, t, n, purpose, hashlib.sha256(to_bytes(data)).hexdigest())}"


def verify(key: KeyLike, data: Data, token: str, purpose: str = "data",
           max_age_ms: Optional[int] = None, *, now: Optional[int] = None) -> bool:
    """True only if `token` was made with this key for exactly this data and purpose."""
    try:
        head, ts, nonce, tg = token.split(".")
        t = parse_t(ts)
    except (ValueError, TypeError, AttributeError, Rejected):
        return False
    if head != "osfs":
        return False
    if max_age_ms is not None and not -1000 <= (now_ms() if now is None else now) - t <= max_age_ms:
        return False
    return verify_tag(key, t, nonce, tg, purpose, hashlib.sha256(to_bytes(data)).hexdigest())
