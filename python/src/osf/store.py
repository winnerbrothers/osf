# OSF (Orbital State Function)
# Copyright (c) 2026 Winner Brothers Group. All rights reserved.
# Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
# PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
# Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
# requires a separate commercial license. See LICENSE-COMMERCIAL.md.
# https://github.com/winnerbrothers/osf

"""Small persistent store with expiry and atomic single-use reads. SQLite file or memory."""
from __future__ import annotations

import os
import sqlite3
import threading
from typing import Optional

from .core import now_ms


class Store:
    """``Store()`` keeps data in memory; ``Store("osf.db")`` survives restarts (file mode 0600)."""

    def __init__(self, path: str = ":memory:"):
        if path != ":memory:" and not os.path.exists(path):
            os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=10)
        if path != ":memory:":
            self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("CREATE TABLE IF NOT EXISTS osf(kind TEXT, id TEXT, grp TEXT, val TEXT, exp INTEGER,"
                         " PRIMARY KEY(kind,id)) WITHOUT ROWID")

    def put(self, kind: str, id: str, val: str, ttl_ms: Optional[int] = None, grp: str = "") -> None:
        exp = 0 if ttl_ms is None else now_ms() + ttl_ms
        with self._lock:
            self._db.execute("REPLACE INTO osf VALUES(?,?,?,?,?)", (kind, id, grp, val, exp))

    def add(self, kind: str, id: str, val: str, ttl_ms: Optional[int] = None, grp: str = "") -> bool:
        """Insert only if absent. False when it already exists — use it for replay checks."""
        t = now_ms()
        with self._lock:
            self._db.execute("DELETE FROM osf WHERE kind=? AND id=? AND exp>0 AND exp<=?", (kind, id, t))
            c = self._db.execute("INSERT OR IGNORE INTO osf VALUES(?,?,?,?,?)",
                                 (kind, id, grp, val, 0 if ttl_ms is None else t + ttl_ms))
            return c.rowcount == 1

    def get(self, kind: str, id: str) -> Optional[str]:
        with self._lock:
            r = self._db.execute("SELECT val FROM osf WHERE kind=? AND id=? AND (exp=0 OR exp>?)",
                                 (kind, id, now_ms())).fetchone()
        return r[0] if r else None

    def take(self, kind: str, id: str) -> Optional[str]:
        """Read and delete. Exactly one caller wins, also across processes."""
        v = self.get(kind, id)
        return v if v is not None and self.delete(kind, id) else None

    def delete(self, kind: str, id: str) -> bool:
        with self._lock:
            return self._db.execute("DELETE FROM osf WHERE kind=? AND id=?", (kind, id)).rowcount == 1

    def delete_group(self, kind: str, grp: str) -> int:
        with self._lock:
            return self._db.execute("DELETE FROM osf WHERE kind=? AND grp=?", (kind, grp)).rowcount

    def purge(self) -> int:
        with self._lock:
            return self._db.execute("DELETE FROM osf WHERE exp>0 AND exp<=?", (now_ms(),)).rowcount

    def close(self) -> None:
        self._db.close()
