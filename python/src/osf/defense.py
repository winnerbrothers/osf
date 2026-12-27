# OSF (Orbital State Function)
# Copyright (c) 2026 Winner Brothers Group. All rights reserved.
# Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
# PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
# Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
# requires a separate commercial license. See LICENSE-COMMERCIAL.md.
# https://github.com/winnerbrothers/osf

"""Command authentication for unmanned vehicles, ground stations and similar links.

    ground = CommandLink(channel_a);  vehicle = CommandLink(channel_b, on_lost="return_home")
    frame  = ground.command("waypoint", {"lat": 37.5, "lon": 127.0})
    v      = vehicle.receive(frame)       # v.accepted, v.reason, v.name, v.args
    vehicle.status()                      # link state; call it periodically

What it does: refuses forged, altered, replayed, delayed and reflected commands, and notices when
the link is jammed or attacked so the vehicle can run its own fail-safe.
What it cannot do: stop radio jamming, or help once the key is stolen.
"""
from __future__ import annotations

import json
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from .core import Rejected, now_ms, span
from .link import Channel

#: Freshness window (ms) presets. The window must exceed one-way delay plus clock error of the real link.
DELTA_MS = {"datacenter": 5, "lan": 20, "field": 100, "satellite_leo": 200, "satellite_geo": 800, "internet": 2000}

CMD, BEAT = 1, 2


@dataclass(frozen=True)
class Verdict:
    accepted: bool
    reason: str = "ok"                 # ok | malformed | stale | replay | forged | expired
    name: str = ""
    args: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class LinkStatus:
    state: str                         # ok | degraded | attack | lost
    action: str                        # "continue", or the configured fail-safe when lost
    silence_ms: int
    loss_percent: float
    rejected: Dict[str, int]


class CommandLink:
    """Commands and heartbeats over an established :class:`osf.link.Channel`.

    An attacker on the way can see which frames are commands and drop only those; `status` then still says "ok". The sender must
    not take a command for received until the other side has answered it.
    """

    def __init__(self, channel: Channel, *, beat_ms: int = 200, lost_after_ms: int = 1500,
                 on_lost: str = "hold", attack_threshold: int = 5):
        self.ch, self.beat_ms, self.lost_after_ms = channel, span(beat_ms), span(lost_after_ms)
        self.on_lost, self.attack_threshold = on_lost, attack_threshold
        self._last = time.monotonic()
        self._good: deque = deque(maxlen=256)              # (arrival, seq)
        self._bad: deque = deque(maxlen=4096)              # (arrival, reason)

    def command(self, name: str, args: Optional[Dict[str, Any]] = None) -> bytes:
        return self.ch.seal(json.dumps([name, args or {}], separators=(",", ":")).encode(), CMD)

    def heartbeat(self) -> bytes:
        """Send one every `beat_ms`, so silence is noticed even when no command is due."""
        return self.ch.seal(b"", BEAT)

    def receive(self, frame: bytes) -> Verdict:
        try:
            kind, data = self.ch.open_typed(frame)
        except Rejected as e:
            self._bad.append((time.monotonic(), e.reason))
            return Verdict(False, e.reason)
        self._last = time.monotonic()
        self._good.append((self._last, int.from_bytes(frame[2:10], "big")))
        if kind != CMD:
            return Verdict(True, name="heartbeat")
        try:
            name, args = json.loads(data)
        except (ValueError, TypeError, RecursionError):   # from a peer that has the key but is not a CommandLink
            return Verdict(False, "malformed")
        return Verdict(True, name=name, args=args)

    def status(self) -> LinkStatus:
        now = time.monotonic()
        silence = int((now - self._last) * 1000)
        since = now - 10
        bad = Counter(r for t, r in self._bad if t >= since)
        seqs = [s for t, s in self._good if t >= since]
        span = max(seqs) - min(seqs) + 1 if seqs else 0
        loss = 100.0 * (1 - len(seqs) / span) if span else (100.0 if silence > self.beat_ms * 3 else 0.0)
        if silence > self.lost_after_ms:
            state = "lost"
        elif sum(bad.values()) >= self.attack_threshold:
            state = "attack"
        elif loss > 20 or silence > self.beat_ms * 3:
            state = "degraded"
        else:
            state = "ok"
        return LinkStatus(state, self.on_lost if state == "lost" else "continue", silence, round(loss, 1), dict(bad))


class ClockGuard:
    """Notice sudden changes of the system clock, e.g. from spoofed satellite time.

    Compares wall clock and monotonic clock. A slow drift below `tolerance_ms` per check is not detected.
    Channels are unaffected by such jumps: after the handshake they run on the monotonic clock.
    """

    def __init__(self, tolerance_ms: float = 250):
        self.tolerance_ms = tolerance_ms
        self._w, self._m = now_ms(), time.monotonic()

    def check(self, wall_ms: Optional[int] = None) -> bool:
        """True if the clock behaved since the last good check. Use one guard for each source: pass `wall_ms` always or never."""
        w, m = now_ms() if wall_ms is None else wall_ms, time.monotonic()
        jump = (w - self._w) - (m - self._m) * 1000
        good = abs(jump) <= self.tolerance_ms
        if good:                                             # a wrong clock stays wrong until it is right again
            self._w, self._m = w, m
        return good
