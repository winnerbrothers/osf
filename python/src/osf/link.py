# OSF (Orbital State Function)
# Copyright (c) 2026 Winner Brothers Group. All rights reserved.
# Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
# PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
# Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
# requires a separate commercial license. See LICENSE-COMMERCIAL.md.
# https://github.com/winnerbrothers/osf

"""Secure channel between two devices. Spec section 9.

The device that asks for the connection uses `connect`, the other one `accept`:

    b = Link.connect(key, me="uav-7", peer="gcs-1")     a = Link.accept(key, me="gcs-1", peer="uav-7")
    m1 = b.hello();  m2 = a.step(m1);  m3 = b.step(m2);  m4 = a.step(m3);  m5 = b.step(m4);  m6 = a.step(m5);  b.step(m6)
    frame = b.channel.seal(b"hi");  a.channel.open(frame)

Messages are bytes; send them over any transport (TCP, UDP, serial, radio).
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import threading
import time
from typing import NamedTuple, Optional

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .core import (LABEL, M64, KeyLike, OsfError, Rejected, State, _hmac, as_key, ct_equal, new_nonce, now_ms,
                   parse_t, span, tag, verify_tag)

try:
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
    MLKEM768PrivateKey.generate()                         # the module may exist without backend support
    HAVE_MLKEM = True
except (ImportError, UnsupportedAlgorithm):               # classical suite only
    HAVE_MLKEM = False

CLASSIC, HYBRID = "X25519", "X25519MLKEM768"
WINDOW = 1024
MAX_FRAMES = 1 << 32
_HEX16 = re.compile(r"[0-9a-f]{16}\Z")
HANDSHAKE_S = 30.0                                       # a handshake must finish within this time
MAX_MESSAGE = 16_384                                     # bytes; handshake messages are at most about 6,000


class PlanetToken(NamedTuple):
    """A planet token made for one connection (patent: 플래닛 토큰)."""
    addr: str
    t1: int
    lon: int
    lat: int
    az: int
    wh: int
    wv: int

    @staticmethod
    def address(t1: int, lon: int, lat: int, az: int) -> str:
        return hashlib.sha256(f"{LABEL}|addr|{t1}|{lon:016x}|{lat:016x}|{az:016x}".encode()).hexdigest()

    @classmethod
    def create(cls, key: KeyLike, dev: str, t1: int) -> "PlanetToken":
        """Change the stored planet's axis to a fresh random axis and express its point relative to it.

        Floating point is fine here: only the creator computes this and then transmits the integers.
        """
        p = as_key(key).planet(dev)
        turn = lambda u: u / 2**64 * 2 * math.pi
        lat, lon = math.asin(max(-1.0, min(1.0, p.lat / 2**63 - 1))), turn(p.lon)
        pt = (math.cos(lat) * math.cos(lon), math.cos(lat) * math.sin(lon), math.sin(lat))
        r = os.urandom(40)
        u = lambda i: int.from_bytes(r[i:i + 8], "big")
        z, a = u(0) / 2**63 - 1, turn(u(8))               # uniform axis on the sphere
        s = math.sqrt(max(0.0, 1 - z * z))
        ax = (s * math.cos(a), s * math.sin(a), z)
        e1 = _unit(_cross(ax, (0.0, 0.0, 1.0) if abs(z) < 0.9 else (1.0, 0.0, 0.0)))
        e2 = _cross(ax, e1)
        q = lambda rad: int(rad / (2 * math.pi) * 2**64) & M64
        nlon = q(math.atan2(_dot(pt, e2), _dot(pt, e1)))
        nlat = q(math.asin(max(-1.0, min(1.0, _dot(pt, ax)))))
        # azimuth: bearing of the original pole seen from the point, plus a random zero direction
        naz = (q(math.atan2(e1[2], e2[2])) + u(32)) & M64
        return cls(cls.address(t1, nlon, nlat, naz), t1, nlon, nlat, naz, u(16) | 1, u(24) | 1)

    def at(self, t: int) -> State:
        """Predicted state after rotating from t1 to t."""
        dt = t - self.t1
        return State(t, (self.lon + self.wh * dt) & M64, (self.lat + self.wv * dt) & M64, self.az)

    def predict(self, t: int) -> str:
        s = self.at(t)
        return hashlib.sha256(f"{LABEL}|pred|{self.addr}|{t}|{s.lon:016x}|{s.lat:016x}|{s.az:016x}".encode()).hexdigest()

    def info(self) -> str:
        return f"{self.addr}|{self.t1}|{self.lon:016x}|{self.lat:016x}|{self.az:016x}|{self.wh:016x}|{self.wv:016x}"

    @classmethod
    def parse(cls, s: str) -> "PlanetToken":
        f = s.split("|")
        if len(f) != 7 or not all(_HEX16.match(x) for x in f[2:]):
            raise Rejected("malformed")
        t1 = parse_t(f[1])
        v = [int(x, 16) for x in f[2:]]
        tok = cls(f[0], t1, *v)
        if tok.info() != s or not ct_equal(f[0], cls.address(t1, *v[:3])):
            raise Rejected("token address mismatch")
        return tok


def _dot(a, b): return sum(x * y for x, y in zip(a, b))
def _cross(a, b): return (a[1]*b[2]-a[2]*b[1], a[2]*b[0]-a[0]*b[2], a[0]*b[1]-a[1]*b[0])
def _unit(a): n = math.sqrt(_dot(a, a)); return tuple(x / n for x in a)
def _expand(prk: bytes, info: bytes) -> bytes: return _hmac(prk, info + b"\1")      # HKDF-Expand, L = 32
def _sha(b: bytes) -> bytes: return hashlib.sha256(b).digest()


def _unhex(s: str) -> bytes:
    """Lower case only: one encoding per value, as in the other languages. bytes.fromhex would take more."""
    if not isinstance(s, str) or not re.fullmatch(r"(?:[0-9a-f]{2})*", s):
        raise Rejected("malformed")
    return bytes.fromhex(s)


class Channel:
    """Established channel. `seal` and `open` are independent directions; losing frames is harmless."""

    def __init__(self, tx_key, rx_key, tx_tok, rx_tok, base_ms: int, mono: float, delta_ms: int, active_ms: int,
                 session: str):
        self._tk, self._rk, self._tt, self._rt = tx_key, rx_key, tx_tok, rx_tok
        self.delta_ms, self.session = delta_ms, session
        self._base, self._t0 = base_ms, mono              # link time was base_ms when the monotonic clock showed mono
        self.expires = min(tx_tok.t1, rx_tok.t1) + active_ms
        self._seq, self._hi, self._bits = 0, -1, 0
        self._lock = threading.Lock()                     # two threads must not take the same number or open the same frame

    def time(self) -> int:
        return int(self._base + (time.monotonic() - self._t0) * 1000)

    @staticmethod
    def _fk(k, tok, head, t):
        s = tok.at(t)
        return _hmac(k, head + s.lon.to_bytes(8, "big") + s.lat.to_bytes(8, "big") + s.az.to_bytes(8, "big"))

    def seal(self, data: bytes, type: int = 0) -> bytes:
        with self._lock:
            t = self.time()
            if self._tk is None or t >= self.expires or self._seq >= MAX_FRAMES:
                raise OsfError("channel expired: make a new link")
            seq, self._seq = self._seq, self._seq + 1
            head = bytes((1, type)) + seq.to_bytes(8, "big") + t.to_bytes(8, "big")
            return head + AESGCM(self._fk(self._tk, self._tt, head, t)).encrypt(seq.to_bytes(12, "big"), data, head)

    def open(self, frame: bytes) -> bytes:
        return self.open_typed(frame)[1]

    def open_typed(self, frame: bytes):
        """Return (type, data) or raise `Rejected` with reason malformed|expired|stale|replay|forged."""
        if not isinstance(frame, (bytes, bytearray)) or len(frame) < 34 or frame[0] != 1:
            raise Rejected("malformed")
        with self._lock:
            return self._open(bytes(frame))

    def _open(self, frame: bytes):
        head, seq, t = frame[:18], int.from_bytes(frame[2:10], "big"), int.from_bytes(frame[10:18], "big")
        now = self.time()
        if self._rk is None or now >= self.expires:
            raise Rejected("expired")
        if abs(now - t) > self.delta_ms:
            raise Rejected("stale")
        back = self._hi - seq
        if seq >= MAX_FRAMES or back >= WINDOW or (back >= 0 and self._bits >> back & 1):
            raise Rejected("replay")
        try:
            data = AESGCM(self._fk(self._rk, self._rt, head, t)).decrypt(seq.to_bytes(12, "big"), frame[18:], head)
        except InvalidTag:
            raise Rejected("forged") from None
        if back < 0:                                      # state changes only after authentication
            self._bits = ((self._bits << -back) | 1) & ((1 << WINDOW) - 1)
            self._hi = seq
        else:
            self._bits |= 1 << back
        return frame[1], data

    def close(self) -> None:
        """Forget the keys and both planets. Python cannot guarantee that memory is wiped."""
        with self._lock:
            self._tk = self._rk = self._tt = self._rt = None


class Link:
    """Handshake state machine. `step(message)` returns the next message, or None when finished."""

    def __init__(self, key, me, peer, initiator, suite, delta_ms, active_ms, max_rtt_ms):
        for n in (me, peer):
            if not n or "|" in n or "\n" in n or len(n) > 128:
                raise ValueError("bad device id")
        if me == peer:
            raise ValueError("the two device ids must differ")
        if suite not in (CLASSIC, HYBRID):
            raise ValueError("unknown suite")
        if suite == HYBRID and not HAVE_MLKEM:
            raise OsfError("ML-KEM needs a newer `cryptography` package")
        self._k, self.me, self.peer, self._ini, self.suite = as_key(key), me, peer, initiator, suite
        self._delta, self._active, self._max_rtt = span(delta_ms), span(active_ms), max_rtt_ms if max_rtt_ms is None else span(max_rtt_ms)
        self._n, self._dead, self.channel, self.rtt_ms = 0, False, None, None  # type: ignore[assignment]
        self.planets = None                              # addresses of the two planets once they have met

    @classmethod
    def connect(cls, key: KeyLike, me: str, peer: str, *, suite: Optional[str] = None, delta_ms: int = 2000,
                active_ms: int = 3600_000, max_rtt_ms: Optional[float] = None) -> "Link":
        return cls(key, me, peer, True, suite or (HYBRID if HAVE_MLKEM else CLASSIC), delta_ms, active_ms, max_rtt_ms)

    @classmethod
    def accept(cls, key: KeyLike, me: str, peer: str, *, suite: Optional[str] = None, delta_ms: int = 2000,
               active_ms: int = 3600_000, max_rtt_ms: Optional[float] = None) -> "Link":
        """The suite must match the peer's; a different one is refused, so it cannot be downgraded."""
        return cls(key, me, peer, False, suite or (HYBRID if HAVE_MLKEM else CLASSIC), delta_ms, active_ms, max_rtt_ms)

    # -- messages ----------------------------------------------------------
    def hello(self) -> bytes:
        if not self._ini or self._n:
            raise OsfError("hello() is the first call on the connecting side")
        self._x, pk = X25519PrivateKey.generate(), b""
        pk = self._x.public_key().public_bytes_raw()
        if self.suite == HYBRID:
            self._kem = MLKEM768PrivateKey.generate()
            pk += self._kem.public_key().public_bytes_raw()
        nb, self._tb = new_nonce(32), now_ms()
        self._m1 = f"1|{self.suite}|{self.peer}|{self.me}|{nb}|{self._tb}|{pk.hex()}"
        self._mono, self._n = time.monotonic(), 1
        self._start = self._mono
        return json.dumps({"m": self._m1, "tag": tag(self._k, self._tb, nb, "link1", _sha(self._m1.encode()).hex())}).encode()

    def step(self, msg: bytes) -> Optional[bytes]:
        if self._dead:
            raise Rejected("handshake already failed")
        if self._n and time.monotonic() - self._start > HANDSHAKE_S:
            self._dead = True
            raise Rejected("handshake took too long")
        try:
            if len(msg) > MAX_MESSAGE:
                raise Rejected("message too long")
            return self._step(msg)
        except Rejected:
            self._dead = True
            raise
        except (ValueError, KeyError, TypeError, AttributeError, InvalidTag, RecursionError):   # the last from deeply nested JSON
            self._dead = True
            raise Rejected("handshake failed") from None

    def _step(self, msg: bytes) -> Optional[bytes]:
        n = self._n
        if self._ini:
            fn = {1: self._on2, 3: self._on4, 5: self._on6}.get(n)
        else:
            fn = {0: self._on1, 2: self._on3, 4: self._on5}.get(n)
        if fn is None:
            raise OsfError("unexpected message")
        return fn(msg)

    def _on1(self, msg):
        d = json.loads(msg)
        m1 = d["m"]
        v, suite, a, b, nb, tb, pk = m1.split("|")
        t = parse_t(tb)
        if not verify_tag(self._k, t, nb, d["tag"], "link1", _sha(m1.encode()).hex()):
            raise Rejected("request not authentic")
        if v != "1" or suite != self.suite or a != self.me or b != self.peer:
            raise Rejected("wrong suite or identity")
        pkb, x = _unhex(pk), X25519PrivateKey.generate()
        ss, pka = x.exchange(X25519PublicKey.from_public_bytes(pkb[:32])), x.public_key().public_bytes_raw()
        if self.suite == HYBRID:
            k, ct = MLKEM768PublicKey.from_public_bytes(pkb[32:]).encapsulate()
            ss, pka = ss + k, pka + ct
        elif len(pkb) != 32:
            raise Rejected("malformed")
        # The wall clock is read once; a later clock correction cannot disturb the link.
        self._ta, self._mono = now_ms(), time.monotonic()
        self._start, self._peer_t, self._peer_m = self._mono, self._ta, self._mono
        m2 = f"1|{new_nonce(32)}|{self._ta}|{pka.hex()}"
        self._keys(m1, m2, ss)
        self._t1 = PlanetToken.create(self._k, self.me, self._ta)            # claim 9 (a)
        self._n = 2
        return json.dumps({"m": m2, "box": self._seal(self._hsA, 2, self._t1.info())}).encode()

    def _on2(self, msg):
        now = time.monotonic()
        rtt = (now - self._mono) * 1000
        d = json.loads(msg)
        v, _na, ta, pk = d["m"].split("|")
        pka = _unhex(pk)
        ss = self._x.exchange(X25519PublicKey.from_public_bytes(pka[:32]))
        if self.suite == HYBRID:
            ss += self._kem.decapsulate(pka[32:])
        elif len(pka) != 32:
            raise Rejected("malformed")
        self._keys(self._m1, d["m"], ss)
        self._x = self._kem = None
        self._t1 = PlanetToken.parse(self._open(self._hsA, 2, d["box"]))
        if v != "1" or self._t1.t1 != parse_t(ta):
            raise Rejected("malformed")
        self._sample(rtt, self._t1.t1)
        t2 = self._t1.t1 + int((time.monotonic() - now) * 1000)   # never ahead of the peer's clock
        self._n = 3
        self._mono = time.monotonic()
        return self._seal(self._hsB, 3, f"{t2}|{self._t1.predict(t2)}").encode()  # claim 9 (b)

    def _on3(self, msg):
        rtt = (time.monotonic() - self._mono) * 1000
        t2, h = self._open(self._hsB, 3, msg.decode()).split("|")
        t2 = parse_t(t2)
        if not self._ta <= t2 <= self._ta + rtt + 50 or not ct_equal(h, self._t1.predict(t2)):
            raise Rejected("prediction does not match")
        self._sample(rtt)
        self._n, self._mono = 4, time.monotonic()
        return self._seal(self._hsA, 4, f"connect|{self._linktime()}").encode()

    def _on4(self, msg):
        rtt = (time.monotonic() - self._mono) * 1000
        word, t = self._open(self._hsA, 4, msg.decode()).split("|")
        if word != "connect":
            raise Rejected("malformed")
        self._sample(rtt, parse_t(t))
        self._relay_check()
        self._t2 = PlanetToken.create(self._k, self.me, self._linktime())      # claim 9 (c)
        self._n = 5
        return self._seal(self._hsB, 5, self._t2.info()).encode()

    def _on5(self, msg):
        rtt = (time.monotonic() - self._mono) * 1000
        self._t2 = PlanetToken.parse(self._open(self._hsB, 5, msg.decode()))
        self._sample(rtt)
        self._relay_check()
        t2 = max(self._t2.t1, self._linktime())
        out = self._seal(self._hsA, 6, f"{t2}|{self._t2.predict(t2)}").encode()
        self._finish()
        return out

    def _on6(self, msg):
        t2, h = self._open(self._hsA, 6, msg.decode()).split("|")
        t2 = parse_t(t2)
        if not self._t2.t1 <= t2 <= self._linktime() + self.rtt_ms + 50 or not ct_equal(h, self._t2.predict(t2)):
            raise Rejected("prediction does not match")
        self._finish()
        return None

    # -- keys --------------------------------------------------------------
    def _linktime(self, now=None) -> int:
        """The accepting side's clock: its own on that side, an estimate on the connecting side."""
        return int(self._peer_t + ((time.monotonic() if now is None else now) - self._peer_m) * 1000)

    def _sample(self, rtt, peer_t=None):
        """Keep the shortest of two round trips: its midpoint estimate is wrong by at most rtt/2."""
        if self.rtt_ms is None or rtt < self.rtt_ms:
            self.rtt_ms = rtt
            if peer_t is not None:
                self._peer_t, self._peer_m = peer_t, self._mono + rtt / 2000

    def _relay_check(self):
        if self._max_rtt is not None and self.rtt_ms > self._max_rtt:
            raise Rejected("round trip too long (possible relay)")

    def _keys(self, m1, m2, ikm):
        self._th = _sha(f"{m1}\n{m2}".encode())
        psk = self._k.mac(f"{LABEL}|link|{self._th.hex()}".encode())
        self._prk = _hmac(psk, ikm)
        self._hsA = _expand(self._prk, b"osf hs a>b" + self._th)
        self._hsB = _expand(self._prk, b"osf hs b>a" + self._th)

    def _seal(self, k, n, s: str) -> str:
        return AESGCM(k).encrypt(n.to_bytes(12, "big"), s.encode(), self._th).hex()

    def _open(self, k, n, h: str) -> str:
        return AESGCM(k).decrypt(n.to_bytes(12, "big"), _unhex(h), self._th).decode()

    def _finish(self):
        th = _sha(self._th + _sha(self._t1.info().encode()) + _sha(self._t2.info().encode()))
        ka, kb = _expand(self._prk, b"osf ch a>b" + th), _expand(self._prk, b"osf ch b>a" + th)
        a = (kb, ka, self._t2, self._t1) if self._ini else (ka, kb, self._t1, self._t2)
        now = time.monotonic()
        self.channel = Channel(*a, self._linktime(now), now, self._delta, self._active, th.hex()[:16])
        self.planets = (self._t1.addr, self._t2.addr)
        self._prk = self._hsA = self._hsB = self._t1 = self._t2 = None   # the channel has its own references
        self._n = 6


def pair(key: KeyLike, connecting: str, accepting: str, **kw):
    """Run the whole handshake in one process (tests, simulations). Returns (connecting, accepting) channels."""
    b, a = Link.connect(key, connecting, accepting, **kw), Link.accept(key, accepting, connecting, **kw)
    m, turn = b.hello(), a
    while m is not None:
        m = turn.step(m)
        turn = b if turn is a else a
    return b.channel, a.channel
