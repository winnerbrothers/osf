# OSF (Orbital State Function)
# Copyright (c) 2026 Winner Brothers Group. All rights reserved.
# Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
# PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
# Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
# requires a separate commercial license. See LICENSE-COMMERCIAL.md.
# https://github.com/winnerbrothers/osf

"""Meeting: two planets made for one act, gone when the act is done. Spec section 10.

    door = osf.Meeting.accept(key, "door", "phone", allowed={"open"})
    phone = osf.Meeting.request(key, "phone", "door", "open")
    m = phone.start()                                  # pass messages back and forth until step() returns None
"""
from __future__ import annotations

import time
from typing import Collection, Optional, Tuple

from .core import Data, KeyLike, OsfError, Rejected, span, to_bytes
from .link import Link

DATA, ACT, FINAL = 0, 1, 2                               # frame types


class Meeting:
    """One act between two parties. Each side makes a planet for it; both are forgotten when the act ends.

    It ends with `finish()` on either side, `end()`, `idle_ms` without a valid message from the peer (None: no limit),
    or `active_ms` after the start. Forged or damaged messages are refused and do not end it.
    """

    def __init__(self, link: Link, act: Optional[str], data: bytes, allowed, idle_ms: Optional[float]):
        self._link, self._allowed, self._idle = link, allowed, idle_ms if idle_ms is None else span(idle_ms)
        self.act, self.data = act, data                  # what is asked for; on the accepting side known when `ready`
        self.peer = link.peer                            # who the other side is; proved when `ready`
        self.note = None                                 # for the program that uses it
        self.ready, self.planets, self._ch, self._heard = False, None, None, 0.0  # type: ignore[assignment]

    @classmethod
    def request(cls, key: KeyLike, me: str, peer: str, act: str, data: Data = b"", *,
                idle_ms: Optional[float] = 60_000, **link) -> "Meeting":
        if not 1 <= len(act.encode()) <= 64:
            raise ValueError("an act has a name of 1 to 64 bytes")
        return cls(Link.connect(key, me, peer, **link), act, to_bytes(data), None, idle_ms)

    @classmethod
    def accept(cls, key: KeyLike, me: str, peer: str, allowed: Collection[str], *,
               idle_ms: Optional[float] = 60_000, **link) -> "Meeting":
        if isinstance(allowed, str):
            raise TypeError("allowed is a set of act names")
        return cls(Link.accept(key, me, peer, **link), None, b"", frozenset(allowed), idle_ms)

    # -- meeting -----------------------------------------------------------
    def start(self) -> bytes:
        return self._gone_check().hello()

    def step(self, msg: bytes) -> Optional[bytes]:
        """Next message for the peer, or None when there is nothing to send. Then `ready` is True."""
        link = self._gone_check()
        if self._ch is None:
            try:
                out = link.step(msg)
            except Rejected:
                self.end()
                raise
            if link.channel is not None:
                self._ch, self._heard = link.channel, time.monotonic()
                self.planets = link.planets
                if self._allowed is None:
                    a = self.act.encode()                # type: ignore[union-attr]
                    out, self.ready = self._ch.seal(bytes((len(a),)) + a + self.data, ACT), True
            return out
        if self.ready:
            raise OsfError("the planets have met: use say() and hear()")
        kind, d = self._ch.open_typed(msg)
        try:
            if kind != ACT or not d or not 1 <= d[0] <= 64 or len(d) < 1 + d[0]:
                raise Rejected("malformed")
            act = d[1:1 + d[0]].decode()
            if act not in self._allowed:
                raise Rejected("act not allowed")
        except (Rejected, UnicodeDecodeError) as e:
            self.end()
            raise e if isinstance(e, Rejected) else Rejected("malformed") from None
        self.act, self.data, self.ready, self._heard = act, d[1 + d[0]:], True, time.monotonic()
        return None

    # -- work --------------------------------------------------------------
    def say(self, data: Data) -> bytes:
        return self._open_channel().seal(to_bytes(data), DATA)

    def hear(self, msg: bytes) -> bytes:
        """Data from the peer. After the peer's `finish()` the planets are gone and `alive` is False."""
        kind, d = self._open_channel().open_typed(msg)
        self._heard = time.monotonic()
        if kind not in (DATA, FINAL):
            raise Rejected("malformed")
        if kind == FINAL:
            self.end()
        return d

    def finish(self, data: Data = b"") -> bytes:
        """Last message of the act. This side's planets are gone at once, the peer's when the message arrives."""
        out = self._open_channel().seal(to_bytes(data), FINAL)
        self.end()
        return out

    def end(self) -> None:
        """Forget both planets and all keys. Python cannot guarantee that memory is wiped."""
        if self._ch is not None:
            self._ch.close()
        self._link = self._ch = None                     # type: ignore[assignment]

    @property
    def alive(self) -> bool:
        c = self._ch
        if c is not None and (c.time() >= c.expires or
                              self._idle is not None and (time.monotonic() - self._heard) * 1000 > self._idle):
            self.end()
        return self._ch is not None

    def _gone_check(self) -> Link:
        if self._ch is not None and not self.alive or self._link is None:
            raise Rejected("the planets are gone")
        return self._link

    def _open_channel(self):
        if not self.alive and self._link is None:
            raise Rejected("the planets are gone")
        if not self.ready:
            raise OsfError("the planets have not met yet")
        return self._ch


def meet(key: KeyLike, requester: str, acceptor: str, act: str, data: Data = b"", **kw) -> Tuple[Meeting, Meeting]:
    """Both sides in one process, for tests and simulations. Returns (requesting, accepting)."""
    b, a = Meeting.request(key, requester, acceptor, act, data, **kw), Meeting.accept(key, acceptor, requester, {act}, **kw)
    m, turn = b.start(), a
    while m is not None:
        m = turn.step(m)
        turn = b if turn is a else a
    return b, a
