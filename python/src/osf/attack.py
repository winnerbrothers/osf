# OSF (Orbital State Function)
# Copyright (c) 2026 Winner Brothers Group. All rights reserved.
# Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
# PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
# Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
# requires a separate commercial license. See LICENSE-COMMERCIAL.md.
# https://github.com/winnerbrothers/osf

"""Try to break OSF yourself: ``python -m osf attack``

Each attack really runs. `expected` says what an honest reader should expect: some attacks MUST succeed,
because no symmetric protocol stops them. A test run is evidence about this code, not a security proof.
"""
from __future__ import annotations

import json
import os
import random
import time
from typing import Callable, Dict, List

from . import box, coin, core, link
from .auth import LoginClient, LoginServer, ServerNotAuthentic
from .core import Rejected


def _refused(fn: Callable) -> bool:
    try:
        return fn() in (None, False)
    except (Rejected, ServerNotAuthentic):
        return True


def forge_tag(trials: int = 20_000) -> bool:
    """Guess tags without the key."""
    k, t = core.Key.new(), core.now_ms()
    return any(core.verify_tag(k, t, "n", os.urandom(32).hex()) for _ in range(trials))


def flip_every_bit() -> bool:
    """Change each single bit of a ciphertext and of a channel frame."""
    k = core.new_key()
    c = box.encrypt(k, "launch code")
    h, body = c.rsplit(".", 1)
    raw = core.unb64u(body)
    for i in range(len(raw) * 8):
        m = bytearray(raw)
        m[i // 8] ^= 1 << (i % 8)
        if not _refused(lambda: box.decrypt(k, h + "." + core.b64u(bytes(m)))):
            return True
    a, b = link.pair(k, "a", "b")
    f = a.seal(b"command")
    for i in range(len(f) * 8):
        m = bytearray(f)
        m[i // 8] ^= 1 << (i % 8)
        if not _refused(lambda: b.open(bytes(m))):
            return True
    return b.open(f) != b"command"                     # the genuine frame must still work


def replay() -> bool:
    """Send a captured login answer, frame and transaction a second time."""
    m = LoginServer(core.new_key())
    c = LoginClient("u", m.enroll("u"))
    hello = c.start()
    ans = c.answer(m.challenge("u", hello["nonce"]))
    ok1, again = m.login(ans), m.login(ans)
    a, b = link.pair(core.new_key(), "a", "b")
    f = a.seal(b"x")
    b.open(f)
    k, v, tx = core.new_key(), coin.TxVerifier(), {"to": "김좌진", "amount": 5}
    s = coin.sign_tx(k, tx)
    v.accept(k, tx, s)
    return ok1 is None or again is not None or not _refused(lambda: b.open(f)) or v.accept(k, tx, s)


def swap_key_exchange() -> bool:
    """Man in the middle replaces the ephemeral public keys in the handshake."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    mine = X25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    k = core.new_key()
    a, b = link.Link.accept(k, "a", "b"), link.Link.connect(k, "b", "a")
    d = json.loads(b.hello())
    p = d["m"].split("|")
    p[6] = mine + p[6][64:]
    d["m"] = "|".join(p)
    if not _refused(lambda: a.step(json.dumps(d).encode())):
        return True
    a, b = link.Link.accept(k, "a", "b"), link.Link.connect(k, "b", "a")
    d = json.loads(a.step(b.hello()))
    p = d["m"].split("|")
    p[3] = mine + p[3][64:]
    d["m"] = "|".join(p)
    return not _refused(lambda: b.step(json.dumps(d).encode()))


def reflect() -> bool:
    """Send a device its own messages back ("Selfie" attack on shared-key handshakes)."""
    k = core.new_key()
    b, a = link.Link.connect(k, "x", "y"), link.Link.accept(k, "x", "y")
    if not _refused(lambda: a.step(b.hello())):
        return True
    c, _ = link.pair(k, "x", "y")
    return not _refused(lambda: c.open(c.seal(b"hi")))


def fake_server() -> bool:
    """A phishing server without the key asks the client to log in."""
    c = LoginClient("u", core.new_key())
    m = c.start()
    evil = LoginServer(core.new_key())
    evil.enroll("u")
    return not _refused(lambda: c.answer(evil.challenge("u", m["nonce"])))


def relayed_login() -> bool:
    """A phishing site forwards every message between the user and the real server in real time."""
    srv = LoginServer(core.new_key(), site="https://bank.example")
    c = LoginClient("u", srv.enroll("u"), site="https://bank-example.evil")       # the address the user is really connected to
    m = c.start()
    return not _refused(lambda: srv.login(c.answer(srv.challenge("u", m["nonce"]))))


def cross_purpose() -> bool:
    """Use a login/data authenticator as a payment."""
    k, tx = core.new_key(), {"to": "attacker", "amount": 1}
    return coin.TxVerifier().accept(k, tx, core.sign(k, coin.canonical_tx(tx), "data"))


def leaked_instant() -> bool:
    """Attacker learns the complete state and derived key of one instant; tries the next millisecond."""
    k, t = core.Key.new(), core.now_ms()
    leaked = k.state_key(t)
    p = k.planet()                                     # even the whole planet, but not the seed
    guess = core._hmac(leaked, p.at(t + 1).canonical().encode())
    forged = core._hmac(guess, f"{core.LABEL}|tag|auth|{t + 1}|n|".encode()).hex()
    return core.verify_tag(k, t + 1, "n", forged)


def fuzz(trials: int = 3000) -> bool:
    """Random garbage and mutations into every parser; anything but a clean refusal counts as broken."""
    k = core.new_key()
    a, b = link.pair(k, "a", "b")
    seeds = [box.encrypt(k, "x"), core.sign(k, "x"), k]
    for _ in range(trials):
        s = list(random.choice(seeds))
        for _ in range(random.randint(1, 4)):
            s[random.randrange(len(s))] = chr(random.choice([46, 48, 65, 0, 95, 0x7f, 0x3b1]))
        s = "".join(s)
        if s in seeds:
            continue
        if not _refused(lambda: box.decrypt(k, s)) or core.verify(k, "x", s):
            return True
        if not _refused(lambda: b.open(os.urandom(random.randint(0, 80)))):
            return True
    return False


def stolen_key() -> bool:
    """Attacker copies the key file. Nothing in a shared-key system can stop this."""
    k = core.new_key()
    srv = LoginServer(core.new_key())
    srv.enroll("u", k)
    c = LoginClient("u", str(k))
    m = c.start()
    return srv.login(c.answer(srv.challenge("u", m["nonce"]))) is not None


def fast_relay() -> bool:
    """Attacker forwards a genuine, unmodified frame quickly, inside the freshness window."""
    a, b = link.pair(core.new_key(), "a", "b")
    f = a.seal(b"cmd")
    time.sleep(0.02)
    return b.open(f) == b"cmd"


#: (function, does the attack succeed by design?)
ATTACKS = [(forge_tag, False), (flip_every_bit, False), (replay, False), (swap_key_exchange, False),
           (reflect, False), (fake_server, False), (relayed_login, False), (cross_purpose, False), (leaked_instant, False),
           (fuzz, False), (stolen_key, True), (fast_relay, True)]


def run_all() -> List[Dict]:
    out = []
    for fn, expected in ATTACKS:
        got = fn()
        out.append({"attack": fn.__name__, "what": (fn.__doc__ or "").strip().split("\n")[0],
                    "succeeded": got, "expected": expected, "as_documented": got == expected})
    return out
