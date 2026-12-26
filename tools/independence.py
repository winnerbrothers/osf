"""Is OSF anything more than the hash under it? Two experiments:  python tools/independence.py

1. Replace every symmetric building block (SHA-256, and AES-GCM as well) and run the whole attack suite again.
   If the results do not change, the protection comes from the protocol and the blocks are interchangeable.
2. Keep the building blocks and remove the protocol: HMAC-SHA-256 on its own, under the same kinds of attack.

This does not show that OSF is stronger than other complete protocols such as TLS 1.3; they stop these attacks too.
The released package always uses SHA-256 and AES-256-GCM. The replacements exist only inside this script.
"""
import hashlib
import hmac
import os
import sys
import types

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python", "src"))
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305  # noqa: E402

from osf import attack, auth, box, coin, core, link, pairing  # noqa: E402

MODULES = [attack, auth, box, coin, core, link, pairing]


def use(digest, aead):
    """Swap the building blocks inside the library. Everything else stays as released."""
    shim = types.ModuleType("hashlib")
    shim.sha256, shim.pbkdf2_hmac = digest, hashlib.pbkdf2_hmac
    for m in MODULES:
        if hasattr(m, "hashlib"):
            m.hashlib = shim
        if hasattr(m, "AESGCM"):
            m.AESGCM = aead


SETS = [("SHA-256 + AES-256-GCM (released)", hashlib.sha256, AESGCM), ("SHA3-256 + AES-256-GCM", hashlib.sha3_256, AESGCM),
        ("BLAKE2s + AES-256-GCM", hashlib.blake2s, AESGCM), ("SHA3-256 + ChaCha20-Poly1305", hashlib.sha3_256, ChaCha20Poly1305)]


def experiment_1() -> bool:
    good, probe = True, set()
    k, t = core.new_key(), core.now_ms()
    print("1. Same protocol, other building blocks\n")
    for name, digest, aead in SETS:
        use(digest, aead)
        probe.add(core.tag(k, t, "n"))                                  # must differ: proves that the block really changed
        r = attack.run_all()
        refused, ok = sum(not x["succeeded"] for x in r), all(x["as_documented"] for x in r)
        good &= ok
        print(f"   {name:36} {refused} of {len(r)} attacks refused, {'same as released' if ok else 'DIFFERENT'}")
    use(hashlib.sha256, AESGCM)
    good &= len(probe) == len({d for _, d, _ in SETS})
    print("   The two that succeed are key theft and a fast relay; they succeed with every building block.\n")
    return good


class Bare:
    """HMAC-SHA-256 used directly: message plus tag, nothing else. One object is one device or program."""

    def __init__(self, key):
        self.key, self.done = key, []

    def send(self, m: bytes):
        return m, hmac.new(self.key, m, hashlib.sha256).digest()

    def receive(self, m: bytes, tag: bytes) -> bool:
        if not hmac.compare_digest(self.send(m)[1], tag):
            return False
        self.done.append(m)
        return True


def experiment_2() -> bool:
    key = os.urandom(32)
    a, b, login, pay = Bare(key), Bare(key), Bare(key), Bare(key)
    pay_order = a.send(b"pay 5000")
    b.receive(*pay_order)
    b.receive(*pay_order)
    own = a.receive(*a.send(b"open the door"))
    pay.receive(*login.send(b"5000"))                                   # a value signed for one service, sent to another
    phished = a.send(b"login:u")                                        # the client answers whoever asks
    rows = [
        ("forged tag", b.receive(b"x", os.urandom(32)), attack.forge_tag(2000)),
        ("message sent twice", b.done.count(b"pay 5000") == 2, attack.replay()),
        ("own message sent back", own, attack.reflect()),
        ("tag used for another purpose", bool(pay.done), attack.cross_purpose()),
        ("server without the key", login.receive(*phished), attack.fake_server()),
        ("login relayed by another site", login.receive(*phished), attack.relayed_login()),
    ]
    print("2. Same building block, no protocol\n")
    print(f"   {'attack':32}{'HMAC-SHA-256 alone':22}OSF")
    for n, x, y in rows:
        print(f"   {n:32}{'succeeds' if x else 'refused':22}{'succeeds' if y else 'refused'}")
    print("\n   This is expected: a tag function keeps no state and knows no purpose, direction or site.")
    return [r[1] for r in rows] == [False, True, True, True, True, True] and not any(r[2] for r in rows)


if __name__ == "__main__":
    ok = experiment_1() & experiment_2()
    sys.exit(0 if ok else 1)
