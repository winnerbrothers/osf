"""The command line, and refusals that the other tests do not reach."""
import contextlib
import hashlib
import io
import json
import os
import pickle
import tempfile
import unittest
from unittest import mock

try:
    from . import _bootstrap  # noqa: F401
except ImportError:
    import _bootstrap  # noqa: F401

import osf
from osf import Meeting, OsfError, Rejected, coin, defense, link, __main__ as cli
from osf.link import CLASSIC, Link
from osf.meeting import meet
from osf.pairing import Pairing


def run(*argv, password=()):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch("getpass.getpass", side_effect=list(password)):
        code = cli.main(list(argv))
    return code, out.getvalue().strip(), err.getvalue().strip()


class TestCommandLine(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup)
        self.p = lambda name: os.path.join(d.name, name)
        with open(self.p("plain"), "wb") as f:
            f.write("설계도 ".encode() * 1000)

    def test_files(self):
        p = self.p
        self.assertEqual(run("keygen", p("key"))[0], 0)
        if os.name == "posix":
            self.assertEqual(os.stat(p("key")).st_mode & 0o077, 0)
        self.assertEqual(run("keygen", p("key"))[0], 1)                                 # an existing key is never overwritten
        self.assertEqual(run("encrypt", p("key"), p("plain"), p("box"))[0], 0)
        self.assertEqual(run("decrypt", p("key"), p("box"), p("back"))[0], 0)
        with open(p("plain"), "rb") as a, open(p("back"), "rb") as b, open(p("box"), "rb") as c:
            data = a.read()
            self.assertEqual(data, b.read())
            self.assertNotIn(data[:16], c.read())
        run("keygen", p("other"))
        code, _, err = run("decrypt", p("other"), p("box"), p("no"))
        self.assertEqual((code, err[:6], os.path.exists(p("no"))), (1, "error:", False))

    def test_sign_and_verify(self):
        p = self.p
        run("keygen", p("key"))
        code, token, _ = run("sign", p("key"), p("plain"))
        self.assertEqual((code, run("verify", p("key"), p("plain"), token)[:2]), (0, (0, "OK")))
        with open(p("plain"), "ab") as f:
            f.write(b".")
        self.assertEqual(run("verify", p("key"), p("plain"), token)[:2], (1, "INVALID"))
        self.assertEqual(run("verify", p("key"), p("plain"), "xx")[:2], (1, "INVALID"))

    def test_password(self):
        p = self.p
        self.assertEqual(run("keygen", p("key"), "--password", password=["a", "b"])[0], 1)
        self.assertFalse(os.path.exists(p("key")))
        self.assertEqual(run("keygen", p("key"), "--password", password=["백두산", "백두산"])[0], 0)
        self.assertEqual(run("sign", p("key"), p("plain"), password=["백두산"])[0], 0)
        code, out, err = run("sign", p("key"), p("plain"), password=["한라산"])
        self.assertEqual((code, out), (1, ""))
        self.assertIn("password", err)

    def test_output_is_not_the_key(self):
        with tempfile.TemporaryDirectory() as d:
            key, src = os.path.join(d, "k"), os.path.join(d, "s")
            self.assertEqual(run("keygen", key)[0], 0)
            with open(src, "wb") as f:
                f.write(b"x")
            with open(key, "rb") as f:
                before = f.read()
            for what in ("encrypt", "decrypt"):
                code, _, err = run(what, key, src, os.path.join(d, ".", "k"))
                self.assertNotEqual(code, 0)
                self.assertIn("key file", err)
            with open(key, "rb") as f:
                self.assertEqual(f.read(), before)

    def test_wrong_files_give_a_message(self):
        p = self.p
        run("keygen", p("key"))
        with open(p("binary"), "wb") as f:
            f.write(bytes(range(256)))
        open(p("empty"), "w").close()
        for a in (["sign", p("missing"), p("plain")], ["sign", p("key"), p("missing")], ["sign", p("empty"), p("plain")],
                  ["sign", p("binary"), p("plain")], ["decrypt", p("key"), p("plain"), p("x")], ["decrypt", p("key"), p("empty"), p("x")]):
            code, out, err = run(*a)
            self.assertEqual((code, out, err[:6]), (1, "", "error:"), a)
        self.assertFalse(os.path.exists(p("x")))

    def test_attack(self):
        code, out, _ = run("attack")
        self.assertEqual((code, out.splitlines()[-1]), (0, "All results as documented."))


class TestRefusals(unittest.TestCase):
    def setUp(self):
        self.k = osf.new_key()

    def refused(self, *fs, error=Rejected):
        for i, f in enumerate(fs):
            with self.assertRaises(error, msg=i):
                f()

    def test_removed_user(self):
        s = osf.LoginServer(self.k, site="https://example.com")
        s.enroll("이순신", self.k)
        c = osf.LoginClient("이순신", self.k, "https://example.com")
        answer = lambda: c.answer(s.challenge(**{"user": (h := c.start())["user"], "client_nonce": h["nonce"]}))
        late, token = answer(), s.login(answer())
        self.assertEqual(s.whoami(token), "이순신")
        s.remove("이순신")
        self.assertEqual((s.whoami(token), s.login(late), s.is_enrolled("이순신")), (None, None, False))
        self.refused(answer, error=osf.ServerNotAuthentic)                                # the server has no key any more to prove itself with

    def test_login_messages(self):
        s, c = osf.LoginServer(self.k, site="x"), osf.LoginClient("a", self.k, "x")
        self.refused(lambda: s.challenge("\ud800", "0" * 64), lambda: s.challenge("", "0" * 64), lambda: s.challenge("a", "0" * 63), lambda: s.challenge(None, "0" * 64))
        self.refused(lambda: c.answer({}), error=OsfError)
        for bad in ({}, None, [], {"id": 1, "time": 1, "nonce": "0" * 64, "proof": "x"}):
            c.start()
            self.refused(lambda: c.answer(bad), error=osf.ServerNotAuthentic)
        for bad in ({}, None, [], {"id": [], "time": 1, "tag": ""}, {"id": "0" * 32, "time": "1", "tag": ""}, {"id": "0" * 32, "time": True, "tag": ""}):
            self.assertIsNone(s.login(bad))

    def test_keys(self):
        self.refused(lambda: osf.Key(-1, bytes(32)), lambda: osf.Key(0, bytes(31)), lambda: osf.Key.parse(""), lambda: osf.Key.parse("osfk_"), error=osf.InvalidKey)
        self.refused(lambda: pickle.dumps(osf.Key.parse(self.k)), error=TypeError)
        self.refused(lambda: osf.unlock_key("x", "p"), lambda: osf.unlock_key(None, "p"), lambda: osf.unlock_key("osfl.1.AA.AA", "p"), lambda: osf.unlock_key("osfl.가.나.다", "p"))

    def test_handshake_use(self):
        f = lambda **o: Link.connect(self.k, **{"me": "a", "peer": "b", "suite": CLASSIC, **o})
        self.refused(lambda: f(me=""), lambda: f(me="a|b"), lambda: f(peer="a"), lambda: f(suite="none"), error=ValueError)
        x = f(); x.hello()
        self.refused(x.hello, lambda: Link.accept(self.k, "b", "a", suite=CLASSIC).hello(), error=OsfError)
        self.refused(lambda: x.step(b"[" * 5000), lambda: x.step(b"{}"))                 # a failed handshake stays failed

    def test_meeting_use(self):
        b, a = meet(self.k, "이순신", "정문", "열기")
        self.refused(lambda: b.step(b""), lambda: a.step(b""), error=OsfError)
        wrong = b._ch.seal(b"x", 9)                                                    # a frame of a kind that has no meaning here
        self.refused(lambda: a.hear(wrong))
        for first in (b"", b"\x00", b"\x05ab", b"\x01\xff"):                              # the peer has the key but does not follow the format
            r, s = Link.connect(self.k, "a", "b", suite=CLASSIC), Meeting.accept(self.k, "b", "a", {"x"}, suite=CLASSIC)
            m, on = r.hello(), s
            while r.channel is None:
                m, on = on.step(m), (r if on is s else s)
            self.refused(lambda: s.step(r.channel.seal(first, 1)))
            self.assertFalse(s.alive or s.ready)

    def test_pairing(self):
        self.refused(lambda: Pairing("c"), lambda: Pairing("a", suite="X25519MLKEM"), error=ValueError)
        for ra in ('{"X25519":0,"t":0,"r":0,"%s":0}' % ("09" * 32), '["X25519",0.5,"r","%s"]' % ("09" * 32), '["X25519",-1,"r","%s"]' % ("09" * 32),
                   '["X25519",true,"r","%s"]' % ("09" * 32), '["X25519",0,"r",5]'):           # committed, then revealed
            b = Pairing("b", suite=CLASSIC)
            b.reply(json.dumps({"commit": hashlib.sha256(b"osf pair commit" + ra.encode()).hexdigest()}).encode())
            self.refused(lambda: b.finish(ra.encode()))
        a, b = Pairing("a", suite=CLASSIC), Pairing("b", suite=CLASSIC)
        m = b.reply(a.start())
        a._end = 0
        with self.assertRaisesRegex(Rejected, "too long"):
            a.reveal(m)
        self.refused(lambda: Pairing("b").start(), lambda: Pairing("a").reply(b"{}"), error=OsfError)
        junk = [b"", b"\xff", b"{}", b"[]", b"1", b"null", b'"x"', b"[" * 5000, b'["x"]', b'["x","zz"]', b'["x","' + b"00" * 32 + b'"]', "가.나".encode(), b"a.b.c", b"."]
        for j in junk + [b'{"commit":1}', b'{"commit":null}', '{"commit":"가"}'.encode()]:
            for step in range(4):
                a, b = Pairing("a", suite=CLASSIC), Pairing("b", suite=CLASSIC)
                try:
                    m = j if step == 0 else a.start()
                    m = b.reply(m); m = j if step == 1 else m
                    m = a.reveal(m); m = j if step == 2 else m
                    m = b.finish(m); m = j if step == 3 else m
                    a.complete(m)
                    self.fail((j, step))
                except (Rejected, OsfError) as e:
                    self.assertNotIsInstance(e, AssertionError)
        a, b = Pairing("a", suite=CLASSIC), Pairing("b", suite=CLASSIC)
        b.suite = link.HYBRID
        with self.assertRaisesRegex(Rejected, "suite"):
            b.finish(a.reveal(b.reply(a.start())))

    def test_storage_use(self):
        P = osf.StoragePlanet
        self.refused(lambda: P(-1, 1, "a"), lambda: P(1, 0, "a"), lambda: P(1, 1, ""), error=ValueError)
        p = P(3, 60_000, "ET"); box = io.BytesIO(); p.pack(io.BytesIO(b"abc"), box)
        text = p.save(self.k)
        self.assertTrue(P.load(self.k, text).alive)
        with mock.patch("osf.storage.now_ms", return_value=p.born + 60_000):
            self.refused(lambda: P.load(self.k, text), lambda: p.save(self.k))
        self.refused(lambda: P.load(osf.new_key(), text), lambda: P.load(self.k, "x"), lambda: osf.Visitor(io.BytesIO(b"x" * 30)))

    def test_link_quality(self):
        a, b = Link.connect(self.k, "gcs", "uav", suite=CLASSIC), Link.accept(self.k, "uav", "gcs", suite=CLASSIC)
        m, on = a.hello(), b
        while m is not None:
            m, on = on.step(m), (a if on is b else b)
        x, y = defense.CommandLink(a.channel), defense.CommandLink(b.channel)
        frames = [x.heartbeat() for _ in range(20)]
        for i, f in enumerate(frames):
            if i % 2 == 0 or i == 19:
                self.assertTrue(y.receive(f).accepted)
        s = y.status()
        self.assertEqual((s.state, s.loss_percent > 20), ("degraded", True))

    def test_numbers_other_languages_cannot_read(self):
        with self.assertRaises(ValueError):
            coin.sign_tx(self.k, {"amount": 2 ** 60})


if __name__ == "__main__":
    unittest.main()
