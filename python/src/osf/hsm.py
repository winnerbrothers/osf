# OSF (Orbital State Function)
# Copyright (c) 2026 Winner Brothers Group. All rights reserved.
# Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
# PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
# Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
# requires a separate commercial license. See LICENSE-COMMERCIAL.md.
# https://github.com/winnerbrothers/osf

"""Keep the seed inside a PKCS#11 device (HSM, smart card, SoftHSM). ``pip install "planet-osf[hsm]"``

    key = HsmKey.create("/usr/lib/softhsm/libsofthsm2.so", token="osf", pin="1234", label="login-master")
    osf.encrypt(key, "secret")

Create a key once and use ``HsmKey.find`` with the same arguments at every later start: a second key could not read what the first
one encrypted. ``create`` and ``load`` therefore refuse a label that exists.

The device must support CKM_SHA256_HMAC with generic secret keys. Tested with SoftHSM2 (a software
emulator); vendor hardware has not been tested. Per-message keys derived by the device do enter process
memory — the long-term seed does not.
"""
from __future__ import annotations

import hashlib
import os
import threading

import pkcs11
from pkcs11 import Attribute, KeyType, Mechanism, ObjectClass

from .core import Key, KeyLike, OsfError, as_key, ct_equal, now_ms

_lock = threading.RLock()
_sessions: dict = {}


def _pin(pin: str, salt: bytes) -> str:
    return hashlib.scrypt(str(pin).encode(), salt=salt, n=1 << 14, r=8, p=1).hex()


class HsmKey(Key):
    __slots__ = ("_s", "_h")

    def __init__(self, session, handle, t0: int):
        super().__init__(t0, None)
        self._s, self._h = session, handle

    def mac(self, msg: bytes) -> bytes:
        with _lock:                                       # one operation at a time per session
            try:
                return bytes(self._h.sign(msg, mechanism=Mechanism.SHA256_HMAC))
            except pkcs11.exceptions.PKCS11Error as e:    # device removed or session closed: the next `find` opens a new one
                for k in [k for k, v in _sessions.items() if v[0] is self._s]:
                    del _sessions[k]
                raise OsfError(f"the hardware device failed: {type(e).__name__}") from e

    @staticmethod
    def _open(module, token, pin):
        """A PKCS#11 login is per process and token, so one session is shared."""
        with _lock:
            s, salt, h = _sessions.get((module, token)) or (None, b"", "")
            if s is None:
                s, salt = pkcs11.lib(module).get_token(token_label=token).open(user_pin=pin, rw=True), os.urandom(16)
                _sessions[(module, token)] = s, salt, _pin(pin, salt)
            elif not ct_equal(h, _pin(pin, salt)):        # the device itself does not ask again
                raise OsfError("wrong PIN")
            return s

    @staticmethod
    def _named(s, label):
        out = []
        for h in s.get_objects({Attribute.CLASS: ObjectClass.SECRET_KEY}):
            p = h.label.split(":", 2)
            if len(p) == 3 and p[0] == "osf" and p[2] == label:
                out.append((h, int(p[1])))
        return out

    @classmethod
    def _new(cls, s, label):
        if cls._named(s, label):
            raise OsfError(f"the device already has a key {label!r}; use HsmKey.find")

    @staticmethod
    def _attrs(label, t0):
        return {Attribute.CLASS: ObjectClass.SECRET_KEY, Attribute.KEY_TYPE: KeyType.GENERIC_SECRET,
                Attribute.TOKEN: True, Attribute.PRIVATE: True, Attribute.SENSITIVE: True,
                Attribute.EXTRACTABLE: False, Attribute.SIGN: True, Attribute.LABEL: f"osf:{t0}:{label}"}

    @classmethod
    def create(cls, module: str, token: str, pin: str, label: str) -> "HsmKey":
        """Generate the seed in the device. It can never be exported — so it cannot be shared either:
        use this for server master keys, and `load` for keys two parties must hold."""
        s, t0 = cls._open(module, token, pin), now_ms()
        cls._new(s, label)
        a = cls._attrs(label, t0)
        lab = a.pop(Attribute.LABEL)
        for x in (Attribute.CLASS, Attribute.KEY_TYPE, Attribute.TOKEN):
            a.pop(x)
        h = s.generate_key(KeyType.GENERIC_SECRET, 256, label=lab, store=True,
                           mechanism=Mechanism.GENERIC_SECRET_KEY_GEN, template=a,
                           capabilities=pkcs11.MechanismFlag.SIGN | pkcs11.MechanismFlag.VERIFY)
        return cls(s, h, t0)

    @classmethod
    def load(cls, module: str, token: str, pin: str, label: str, key: KeyLike) -> "HsmKey":
        """Import an existing key once; afterwards the device refuses to give it back."""
        k, s = as_key(key), cls._open(module, token, pin)
        cls._new(s, label)
        h = s.create_object({**cls._attrs(label, k.t0), Attribute.VALUE: k._seed})
        return cls(s, h, k.t0)

    @classmethod
    def find(cls, module: str, token: str, pin: str, label: str) -> "HsmKey":
        """`KeyError` if there is no key with this label."""
        s = cls._open(module, token, pin)
        found = cls._named(s, label)
        if len(found) > 1:                                # made by an older version; which one is right only the owner knows
            raise OsfError(f"the device has {len(found)} keys {label!r}; delete the wrong ones")
        if not found:
            raise KeyError(label)
        return cls(s, *found[0])
