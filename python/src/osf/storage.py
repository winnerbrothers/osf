# OSF (Orbital State Function)
# Copyright (c) 2026 Winner Brothers Group. All rights reserved.
# Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
# PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
# Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
# requires a separate commercial license. See LICENSE-COMMERCIAL.md.
# https://github.com/winnerbrothers/osf

"""Storage planet: a planet as large as the data it carries, with a limited life. Spec section 11.

The data is encrypted piece by piece and may be copied anywhere. The keys of the pieces come only from the planet, which
stays with its owner. The recipient asks for them in a `Meeting`. When the planet's life ends the keys cannot be made any more.
"""
from __future__ import annotations

import json
import os
import time
from typing import BinaryIO, Iterator, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .box import _read, decrypt, encrypt
from .core import MAX_T, KeyLike, OsfError, Rejected, _hmac, now_ms
from .meeting import Meeting

ACT = "osf.storage"
PIECE = 1 << 20
MAGIC = b"OSFSTOR\n"


class StoragePlanet:
    """Kept by the owner. `size` is the most it can carry, in bytes; `life_ms` counts from its creation."""

    def __init__(self, size: int, life_ms: int, recipient: str, *, _born: Optional[int] = None,
                 _id: Optional[bytes] = None, _seed: Optional[bytes] = None):
        if not 0 <= size <= MAX_T or not 0 < life_ms <= MAX_T or size % 1 or life_ms % 1 or not recipient \
                or "|" in recipient or "\n" in recipient or len(recipient) > 128:
            raise ValueError("bad size, life or recipient")
        recipient.encode()
        self.size, self.recipient = int(size), recipient
        self.life_ms, self.id = int(life_ms), _id or os.urandom(16)
        self.born = now_ms() if _born is None else _born
        # also on the monotonic clock, so that setting the clock back does not add to the life
        self._end = time.monotonic() + (self.born + self.life_ms - now_ms()) / 1000
        self._seed: Optional[bytes] = _seed or os.urandom(32)
        self._packed = False

    @property
    def radius(self) -> float:
        """Radius of a sphere with one unit of volume per byte."""
        return (3 * self.size / (4 * 3.141592653589793)) ** (1 / 3)

    @property
    def alive(self) -> bool:
        if self._seed is not None and (not self.born - 1000 <= now_ms() < self.born + self.life_ms or time.monotonic() >= self._end):
            self._seed = None
        return self._seed is not None

    def end(self) -> None:
        self._seed = None

    def __reduce_ex__(self, protocol):                   # copy and pickle: two copies could be loaded with different data under the same keys
        raise OsfError("a planet cannot be copied; use save() after pack()")

    def _key(self, i: int) -> bytes:
        if not self.alive:
            raise Rejected("the planet is gone")
        return _hmac(self._seed, b"OSF|storage|" + self.id + i.to_bytes(8, "big"))  # type: ignore[arg-type]

    def pack(self, src: BinaryIO, dst: BinaryIO) -> int:
        """Encrypt `src` into `dst` once and return its length. More than `size` bytes do not fit."""
        if self._packed:
            raise OsfError("the planet is already loaded")
        self._packed = True
        dst.write(MAGIC + self.id)
        i, n, cur = 0, 0, _read(src, PIECE)
        while True:
            nxt = _read(src, PIECE) if len(cur) == PIECE else b""
            n += len(cur)
            if n > self.size:
                raise OsfError("the planet is too small for this data")
            dst.write(AESGCM(self._key(i)).encrypt(bytes(12), cur, _aad(self.id, i, not nxt)))
            if not nxt:
                return n
            i, cur = i + 1, nxt

    def answer(self, m: Meeting, msg: bytes) -> bytes:
        """The recipient asked for a piece in meeting `m`: give its key. Ends the meeting when the planet is gone."""
        q = m.hear(msg)
        if m.act != ACT or m.peer != self.recipient or m.data != self.id or len(q) != 8:
            m.end()
            raise Rejected("malformed")
        return m.say(self._key(int.from_bytes(q, "big"))) if self.alive else m.finish()

    def meeting(self, key: KeyLike, me: str, **kw) -> Meeting:
        return Meeting.accept(key, me, self.recipient, {ACT}, **kw)

    def save(self, key: KeyLike) -> str:
        """Encrypted text that `load` accepts until the life ends. Delete every copy to end the planet early."""
        if not self.alive:
            raise Rejected("the planet is gone")
        if not self._packed:                             # two copies could be loaded with different data under the same keys
            raise OsfError("load the planet with pack() before saving it")
        return encrypt(key, json.dumps([self.size, self.life_ms, self.recipient, self.born, self.id.hex(),
                                        self._seed.hex(), True]), "storage-planet")  # type: ignore[union-attr]

    @classmethod
    def load(cls, key: KeyLike, text: str) -> "StoragePlanet":
        size, life, to, born, i, s, _ = json.loads(decrypt(key, text, "storage-planet"))
        p = cls(size, life, to, _born=born, _id=bytes.fromhex(i), _seed=bytes.fromhex(s))
        p._packed = True
        if not p.alive:
            raise Rejected("the planet is gone")
        return p


class Visitor:
    """The recipient's side: reads a packed file, one meeting per viewing."""

    def __init__(self, file: BinaryIO):
        self._f = file
        file.seek(0)
        head = _read(file, 24)
        if head[:8] != MAGIC or len(head) != 24:
            raise Rejected("not a storage planet")
        self.id, file_end = head[8:], file.seek(0, 2)
        self.pieces = max(1, -(-(file_end - 24) // (PIECE + 16)))

    def meeting(self, key: KeyLike, me: str, owner: str, **kw) -> Meeting:
        return Meeting.request(key, me, owner, ACT, self.id, **kw)

    def ask(self, m: Meeting, i: int) -> bytes:
        return m.say(i.to_bytes(8, "big"))

    def read(self, m: Meeting, i: int, reply: bytes) -> bytes:
        """The contents of piece `i`, given the owner's reply to `ask(m, i)`."""
        k = m.hear(reply)
        if len(k) != 32:
            raise Rejected("the planet is gone")
        self._f.seek(24 + i * (PIECE + 16))
        try:
            return AESGCM(k).decrypt(bytes(12), _read(self._f, PIECE + 16), _aad(self.id, i, i == self.pieces - 1))
        except (InvalidTag, ValueError):
            raise Rejected("wrong key, altered or truncated file") from None


class Space:
    """Storage one owner has. Planets take part of it and give it back when they end."""

    def __init__(self, capacity: int):
        self.capacity, self._planets = capacity, []       # type: ignore[var-annotated]

    @property
    def free(self) -> int:
        self._planets = [p for p in self._planets if p.alive]
        return self.capacity - sum(p.size for p in self._planets)

    def create(self, size: int, life_ms: int, recipient: str) -> StoragePlanet:
        if size > self.free:
            raise OsfError("not enough space left")
        self._planets.append(StoragePlanet(size, life_ms, recipient))
        return self._planets[-1]


def _aad(pid: bytes, i: int, last: bool) -> bytes:
    return pid + i.to_bytes(8, "big") + (b"\1" if last else b"\0")
