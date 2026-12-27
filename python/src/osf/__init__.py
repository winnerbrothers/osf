# OSF (Orbital State Function)
# Copyright (c) 2026 Winner Brothers Group. All rights reserved.
# Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
# PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
# Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
# requires a separate commercial license. See LICENSE-COMMERCIAL.md.
# https://github.com/winnerbrothers/osf

"""OSF — authentication and encryption with a time-rotating shared state, on standard algorithms.

    import osf
    key = osf.new_key()                              # keep it secret
    box = osf.encrypt(key, "hello")                  # osf.decrypt_text(key, box) -> "hello"
    tok = osf.sign(key, "pay 100");  osf.verify(key, "pay 100", tok)   # True

One act, two planets, gone when it is done: osf.Meeting     Data with a limited life: osf.StoragePlanet
Login: osf.LoginServer / osf.LoginClient     Device link: osf.Link     Vehicles: osf.defense
Transactions: osf.coin     First meeting: osf.Pairing     Hardware keys: osf.hsm
"""
from .core import (InvalidKey, Key, OsfError, Rejected, new_key, sign, tag, verify, verify_tag)
from .box import decrypt, decrypt_file, decrypt_text, encrypt, encrypt_file, lock_key, unlock_key
from .auth import AlreadyEnrolled, LoginClient, LoginServer, ServerNotAuthentic
from .link import Channel, Link
from .meeting import Meeting
from .pairing import Pairing
from .storage import Space, StoragePlanet, Visitor
from .store import Store

__version__ = "0.3.3"
__all__ = ["AlreadyEnrolled", "Channel", "InvalidKey", "Key", "Link", "LoginClient", "LoginServer", "Meeting", "OsfError",
           "Pairing", "Rejected", "ServerNotAuthentic", "Space", "StoragePlanet", "Store", "Visitor", "decrypt", "decrypt_file", "decrypt_text",
           "encrypt", "encrypt_file", "lock_key", "new_key", "sign", "tag", "unlock_key", "verify", "verify_tag"]
