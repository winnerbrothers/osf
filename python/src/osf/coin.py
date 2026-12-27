# OSF (Orbital State Function)
# Copyright (c) 2026 Winner Brothers Group. All rights reserved.
# Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
# PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
# Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
# requires a separate commercial license. See LICENSE-COMMERCIAL.md.
# https://github.com/winnerbrothers/osf

"""Transaction authentication with replay protection.

Symmetric: the issuer that verifies also holds the user's key. This is not a public blockchain signature
and gives no proof towards third parties.
"""
from __future__ import annotations

import hashlib
import json
import time
from collections import OrderedDict, defaultdict
from typing import Any, Dict, Optional

from .core import MAX_T, KeyLike, sign, span, verify
from .store import Store


def canonical_tx(tx: Dict[str, Any]) -> str:
    """Sorted keys, no spaces. Amounts must be integers or strings: floats differ between languages."""
    def check(v):
        if isinstance(v, float):
            raise ValueError("use integers (smallest unit) or strings for amounts, not floats")
        if isinstance(v, int) and abs(v) > MAX_T:
            raise ValueError("integer too large for JSON in other languages: use a string")
        if isinstance(v, dict):
            if type(v) not in (dict, OrderedDict, defaultdict):      # such as a form with two values for one name
                raise ValueError(f"{type(v).__name__} may hold more than its items: use dict")
            if not all(isinstance(k, str) for k in v):
                raise ValueError("names must be text")
        elif isinstance(v, (list, tuple)) and type(v) not in (list, tuple):
            raise ValueError(f"{type(v).__name__} may hold more than its elements: use list")
        for x in v.values() if isinstance(v, dict) else v if isinstance(v, (list, tuple)) else ():
            check(x)
    check(tx)
    return json.dumps(tx, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign_tx(key: KeyLike, tx: Dict[str, Any], *, now: Optional[int] = None) -> str:
    return sign(key, canonical_tx(tx), "tx", now=now)


class TxVerifier:
    """Accepts each signed transaction once, within `max_age_ms`."""

    def __init__(self, store: Optional[Store] = None, max_age_ms: int = 60_000):
        self.store, self.max_age_ms, self._purge = store or Store(), span(max_age_ms), 0.0

    def accept(self, key: KeyLike, tx: Dict[str, Any], token: str) -> bool:
        """False also for data that cannot be a transaction, such as an amount with a decimal point."""
        try:
            data = canonical_tx(tx).encode()
        except (ValueError, TypeError, RecursionError):
            return False
        if not verify(key, data, token, "tx", self.max_age_ms):
            return False
        if time.monotonic() >= self._purge:
            self._purge = time.monotonic() + 60
            getattr(self.store, "purge", int)()
        return self.store.add("tx", hashlib.sha256(token.encode()).hexdigest(), "1", self.max_age_ms * 2 + 2000)
