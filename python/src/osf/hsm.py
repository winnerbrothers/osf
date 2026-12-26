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

The device must support CKM_SHA256_HMAC with generic secret keys. Tested with SoftHSM2 (a software
emulator); vendor hardware has not been tested. Per-message keys derived by the device do enter process
memory — the long-term seed does not.
"""
from __future__ import annotations

import threading

import pkcs11
from pkcs11 import Attribute, KeyType, Mechanism, ObjectClass

from .core import Key, KeyLike, as_key, now_ms

_lock = threading.RLock()
_sessions: dict = {}


class HsmKey(Key):
    __slots__ = ("_s", "_h")

    def __init__(self, session, handle, t0: int):
        super().__init__(t0, None)
        self._s, self._h = session, handle

    def mac(self, msg: bytes) -> bytes:
        with _lock:                                       # one operation at a time per session
            return bytes(self._h.sign(msg, mechanism=Mechanism.SHA256_HMAC))

    @staticmethod
    def _open(module, token, pin):
        """A PKCS#11 login is per process and token, so one session is shared."""
        with _lock:
            s = _sessions.get((module, token))
            if s is None:
                s = pkcs11.lib(module).get_token(token_label=token).open(user_pin=pin, rw=True)
                _sessions[(module, token)] = s
            return s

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
        h = s.create_object({**cls._attrs(label, k.t0), Attribute.VALUE: k._seed})
        return cls(s, h, k.t0)

    @classmethod
    def find(cls, module: str, token: str, pin: str, label: str) -> "HsmKey":
        s = cls._open(module, token, pin)
        for h in s.get_objects({Attribute.CLASS: ObjectClass.SECRET_KEY}):
            p = h.label.split(":", 2)
            if len(p) == 3 and p[0] == "osf" and p[2] == label:
                return cls(s, h, int(p[1]))
        raise KeyError(label)
