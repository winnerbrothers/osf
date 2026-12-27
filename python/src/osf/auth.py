# OSF (Orbital State Function)
# Copyright (c) 2026 Winner Brothers Group. All rights reserved.
# Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
# PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
# Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
# requires a separate commercial license. See LICENSE-COMMERCIAL.md.
# https://github.com/winnerbrothers/osf

"""Passwordless mutual login with server-side sessions. Spec section 8.

Two new planets for every login (spec section 10; needs a server that keeps the meeting between the messages):

Server:  srv = LoginServer(master_key, "osf.db", site="https://example.com")
         key = srv.enroll("이순신")             # give this to the user once
         m = srv.meet("이순신")                 # then m.step(message) until m.ready
         token = srv.session(m); last = m.finish()
Client:  m = Meeting.request(key, "이순신", "https://example.com", "login", suite="X25519")

With the registered planet and two messages in each direction (spec section 8):

Server:  hello = srv.challenge("이순신", cn)    # answer to the client's first message
         token = srv.login(answer)             # session token or None
Client:  c = LoginClient("이순신", key); m = c.start(); answer = c.answer(hello)
"""
from __future__ import annotations

import hashlib
import json
import time
from typing import Collection, Dict, Optional, Union

from . import box
from .core import (Key, KeyLike, OsfError, Rejected, as_key, new_key, new_nonce, now_ms, span, tag,
                   verify_tag)
from .meeting import Meeting
from .store import Store

CHALLENGE_TTL_MS = 60_000


class AlreadyEnrolled(OsfError):
    pass


class ServerNotAuthentic(OsfError):
    """The server could not prove it holds this user's key. Do not continue."""


def _uid(user: str) -> str:
    return hashlib.sha256(user.encode()).hexdigest()


def _is_name(s, site: str) -> bool:
    """A name both kinds of login accept."""
    try:
        return isinstance(s, str) and 1 <= len(s) <= 128 and not set("|\n") & set(s) and s != site and bool(s.encode())
    except UnicodeEncodeError:                           # lone surrogates from JSON
        return False


def _is_nonce(s, size: int = 64) -> bool:
    return isinstance(s, str) and len(s) == size and all(c in "0123456789abcdef" for c in s)


class LoginServer:
    """`master` encrypts user keys at rest. Keep it out of the database (environment or HSM)."""

    def __init__(self, master: KeyLike, store: Union[str, Store] = ":memory:",
                 delta_ms: int = 5000, session_ttl_ms: int = 12 * 3600_000, *, site: str = ""):
        """`site` is the address users connect to, e.g. "https://example.com". Set it: without it, a site that
        relays messages between a user and this server in real time can take over the login."""
        self._m, self.site = as_key(master), site
        self.store = Store(store) if isinstance(store, str) else store
        self.delta_ms, self.session_ttl_ms = span(delta_ms), span(session_ttl_ms)

    # -- enrolment ---------------------------------------------------------
    def enroll(self, user: str, key: Optional[KeyLike] = None) -> str:
        """Create a user. Returns the key; deliver it once over a protected channel (e.g. HTTPS)."""
        if not _is_name(user, self.site):
            raise ValueError("a user name has 1 to 128 characters without '|' and line breaks")
        text = as_key(key).text() if key is not None else new_key()
        if not self.store.add("user", _uid(user), box.encrypt(self._m, text, aad="user|" + user)):
            raise AlreadyEnrolled(user)
        return text

    def is_enrolled(self, user: str) -> bool:
        return self.store.get("user", _uid(user)) is not None

    def replace_key(self, user: str, key: Optional[KeyLike] = None) -> str:
        """Give an existing user a new key in one step and end all sessions. Returns the new key.
        Ask the user for a login with the old key first; a session alone should not be enough."""
        text = as_key(key).text() if key is not None else new_key()
        if not self.is_enrolled(user):
            raise OsfError("no such user")
        self.store.put("user", _uid(user), box.encrypt(self._m, text, aad="user|" + user))
        self.logout_everywhere(user)
        return text

    def remove(self, user: str) -> None:
        self.store.delete("user", _uid(user))
        self.logout_everywhere(user)

    def _user_key(self, user: str, rec: Optional[str] = None) -> Optional[Key]:
        rec = rec or self.store.get("user", _uid(user))
        return Key.parse(box.decrypt_text(self._m, rec, aad="user|" + user)) if rec else None

    # -- login with two planets made for it ----------------------------------
    def meet(self, user: str, acts: Collection[str] = ("login",), *, suite: str = "X25519", **opt) -> Meeting:
        """Our side of a meeting (spec section 10) with this user, whose program calls
        `Meeting.request(key, user, site, act)`. When it is `ready`, call `session()` for a login, or `holds()` before
        carrying out another act. Names nobody has are refused like a wrong key. Browsers need the suite X25519."""
        if not self.site:
            raise OsfError("LoginServer(site=...) is needed: it is this server's name in a meeting")
        if not _is_name(user, self.site):
            raise Rejected("malformed")
        try:
            rec = self.store.get("user", _uid(user))
            key = self._user_key(user, rec) if rec else Key(0, self._m.mac(b"dummy|" + user.encode()))
            m = Meeting.accept(key, self.site, user, acts, suite=suite, **{"delta_ms": self.delta_ms, **opt})   # type: ignore[arg-type]
        except ValueError:
            raise Rejected("malformed") from None
        m.note = [user, rec]
        return m

    def holds(self, m: Meeting) -> bool:
        """The planets of this meeting have met and are alive, and the user's key has not been replaced since."""
        return m.ready and m.alive and m.note[1] is not None and self.store.get("user", _uid(m.note[0])) == m.note[1]

    def session(self, m: Meeting) -> Optional[str]:
        """Session token for the user of a meeting with the act "login", or None."""
        if m.act != "login" or not self.holds(m):
            return None
        self.store.purge()
        token = self._open_session(m.note[0])
        if not self.holds(m):                            # key replaced or user removed meanwhile
            self.logout(token)
            return None
        return token

    # -- login with the registered planet ------------------------------------
    def challenge(self, user: str, client_nonce: str) -> Dict:
        if not isinstance(user, str) or not user or len(user) > 256 or not _is_nonce(client_nonce):
            raise Rejected("malformed")
        try:
            user.encode()
        except UnicodeEncodeError:                       # lone surrogates from JSON
            raise Rejected("malformed") from None
        self.store.purge()
        key = self._user_key(user) or Key(0, self._m.mac(b"dummy|" + user.encode()))
        id_, sn, ts = new_nonce(), new_nonce(32), now_ms()
        self.store.put("chal", id_, json.dumps([user, client_nonce, sn, ts]), CHALLENGE_TTL_MS)
        return {"id": id_, "nonce": sn, "time": ts,
                "proof": tag(key, ts, sn, "login-s", f"{_uid(user)}|{id_}|{client_nonce}|{self.site}")}

    def login(self, answer: Dict) -> Optional[str]:
        """Check the client's answer. Returns a session token, or None."""
        try:
            id_, t, tg = answer["id"], answer["time"], answer["tag"]
        except (KeyError, TypeError):
            return None
        if not _is_nonce(id_, 32) or type(t) is not int:
            return None
        rec = self.store.take("chal", id_)               # single use, consumed even on failure
        if rec is None:
            return None
        user, cn, sn, ts = json.loads(rec)
        enrolled = self.store.get("user", _uid(user))
        key = self._user_key(user, enrolled) if enrolled else None
        if key is None or t < ts or not -1000 <= now_ms() - t <= self.delta_ms:
            return None
        if not verify_tag(key, t, cn, tg, "login-c", f"{_uid(user)}|{id_}|{sn}|{self.site}"):
            return None
        token = self._open_session(user)
        if self.store.get("user", _uid(user)) != enrolled:   # key replaced or user removed meanwhile
            self.logout(token)
            return None
        return token

    # -- sessions ----------------------------------------------------------
    def _open_session(self, user: str) -> str:
        token = new_nonce(32)                            # 256-bit random; only its hash is stored
        self.store.put("sess", _uid(token), user, self.session_ttl_ms, grp=_uid(user))
        return token

    def whoami(self, token: Optional[str]) -> Optional[str]:
        return self.store.get("sess", _uid(token)) if _is_nonce(token) else None

    def logout(self, token: str) -> bool:
        return _is_nonce(token) and self.store.delete("sess", _uid(token))

    def logout_everywhere(self, user: str) -> int:
        return self.store.delete_group("sess", _uid(user))


class LoginClient:
    def __init__(self, user: str, key: KeyLike, site: str = ""):
        """`site` is the address this program is connected to (scheme and host, checked by HTTPS). Never take it
        from the server's answer."""
        self.user, self._k, self.site, self._cn = user, as_key(key), site, None

    def start(self) -> Dict:
        self._cn = new_nonce(32)
        return {"user": self.user, "nonce": self._cn}

    def answer(self, hello: Dict, *, received: Optional[float] = None) -> Dict:
        """Verify the server first; only then produce our own proof."""
        t0 = time.monotonic() if received is None else received
        cn, self._cn = self._cn, None
        if cn is None:
            raise OsfError("call start() first")
        try:
            id_, ts, sn, proof = hello["id"], hello["time"], hello["nonce"], hello["proof"]
        except (KeyError, TypeError):
            raise ServerNotAuthentic("malformed server answer") from None
        if not isinstance(id_, str) or not id_.isascii() or type(ts) is not int or not _is_nonce(sn):
            raise ServerNotAuthentic("malformed server answer")
        u = _uid(self.user)
        if not verify_tag(self._k, ts, sn, proof, "login-s", f"{u}|{id_}|{cn}|{self.site}"):
            raise ServerNotAuthentic("server proof is wrong or made for another site")
        t = ts + int((time.monotonic() - t0) * 1000)
        return {"id": id_, "time": t, "tag": tag(self._k, t, cn, "login-c", f"{u}|{id_}|{sn}|{self.site}")}
