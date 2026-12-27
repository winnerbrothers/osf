"""Behaviour of the library. Every security claim in the docs has a test here or in osf.attack."""
import collections
import io
import json
import os
import random
import tempfile
import threading
import time
import unittest
from http.cookies import SimpleCookie

import _bootstrap  # noqa: F401
import osf
from osf import attack, box, coin, core, defense, link
from osf.core import Rejected


class TestCore(unittest.TestCase):
    def setUp(self):
        self.k = osf.new_key()

    def test_key_text_roundtrip_and_hiding(self):
        k = osf.Key.parse(self.k)
        self.assertEqual(k.text(), self.k)
        self.assertEqual(len(self.k), 59)
        self.assertNotIn(self.k[8:], repr(k) + str(k))
        for bad in ("", "osfk_", self.k[:-1], self.k + "A", "x" + self.k, None, 5):
            with self.assertRaises(osf.InvalidKey):
                osf.Key.parse(bad)

    def test_rotation_is_exact_and_reversible(self):
        p = osf.Key.parse(self.k).planet()
        for _ in range(1000):
            t = random.randrange(core.MAX_T)
            s = p.at(t)
            self.assertEqual((s.lon - p.wh * (t - p.t0)) & core.M64, p.lon)
            self.assertEqual((s.lat - p.wv * (t - p.t0)) & core.M64, p.lat)
            self.assertTrue(all(0 <= x <= 360 for x in s.degrees()) and abs(s.degrees()[0] / 360 * 2 ** 64 - s.lon) < 2 ** 12)

    def test_sign_verify(self):
        s = osf.sign(self.k, "pay 100")
        self.assertTrue(osf.verify(self.k, "pay 100", s))
        self.assertTrue(osf.verify(self.k, b"pay 100", s))
        self.assertFalse(osf.verify(self.k, "pay 900", s))
        self.assertFalse(osf.verify(osf.new_key(), "pay 100", s))
        self.assertFalse(osf.verify(self.k, "pay 100", s, purpose="tx"))
        old = osf.sign(self.k, "x", now=core.now_ms() - 10_000)
        self.assertTrue(osf.verify(self.k, "x", old))
        self.assertFalse(osf.verify(self.k, "x", old, max_age_ms=5000))
        for junk in ("", "osfs...", None, s + ".", s.upper(), "a.b.c.d"):
            self.assertFalse(osf.verify(self.k, "pay 100", junk))

    def test_tag_rejects_ambiguous_fields(self):
        for d, n in (("a|b", "n"), ("", "n"), ("A", "n"), ("auth", "a|b"), ("auth\n", "n"), ("auth", "n\n")):
            with self.assertRaises(ValueError):
                osf.tag(self.k, 1, n, d)


class TestBox(unittest.TestCase):
    def setUp(self):
        self.k = osf.new_key()

    def test_text_bytes_empty_and_aad(self):
        for m in ("", "안녕하세요 🌍", b"\0\xff" * 1000):
            c = osf.encrypt(self.k, m, aad="row 7")
            self.assertEqual(osf.decrypt(self.k, c, aad="row 7"), core.to_bytes(m))
            for k, a in ((self.k, "row 8"), (osf.new_key(), "row 7")):
                with self.assertRaises(Rejected):
                    osf.decrypt(k, c, aad=a)
        self.assertNotEqual(osf.encrypt(self.k, "a"), osf.encrypt(self.k, "a"))

    def test_every_header_character_is_protected(self):
        c = osf.encrypt(self.k, "x")
        for i in range(len(c)):
            for r in "0A.":
                m = c[:i] + r + c[i + 1:]
                if m != c:
                    with self.assertRaises(Rejected):
                        osf.decrypt(self.k, m)

    def test_files(self):
        for n in (0, 1, box.CHUNK - 1, box.CHUNK, box.CHUNK + 1, 3 * box.CHUNK):
            data, e, d = os.urandom(n), io.BytesIO(), io.BytesIO()
            box.encrypt_stream(self.k, io.BytesIO(data), e)
            enc = e.getvalue()
            box.decrypt_stream(self.k, io.BytesIO(enc), d)
            self.assertEqual(d.getvalue(), data)
            c = box.CHUNK + 16
            bad = [enc[:-1], enc + b"x", b"", enc[:31], enc[:32]]
            if n > box.CHUNK:                                     # drop last chunk, swap chunks
                bad += [enc[:32 + c], enc[:32] + enc[32 + c:] + enc[32:32 + c]]
            for b in bad:
                with self.assertRaises(Rejected):
                    box.decrypt_stream(self.k, io.BytesIO(b), io.BytesIO())

    def test_failed_file_leaves_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            p = lambda n: os.path.join(d, n)
            with open(p("a"), "wb") as f:
                f.write(b"secret" * 50000)
            osf.encrypt_file(self.k, p("a"), p("b"))
            with self.assertRaises(Rejected):
                osf.decrypt_file(osf.new_key(), p("b"), p("c"))
            self.assertEqual(sorted(os.listdir(d)), ["a", "b"])

    def test_password(self):
        w = osf.lock_key(self.k, "비밀번호")
        self.assertEqual(osf.unlock_key(w, "비밀번호"), self.k)
        with self.assertRaises(Rejected):
            osf.unlock_key(w, "다른것")


class TestLogin(unittest.TestCase):
    def setUp(self):
        self.master = osf.new_key()
        self.srv = osf.LoginServer(self.master)
        self.key = self.srv.enroll("이순신")

    def _login(self, srv=None, user="이순신", key=None):
        srv, c = srv or self.srv, osf.LoginClient(user, key or self.key)
        m = c.start()
        return srv.login(c.answer(srv.challenge(m["user"], m["nonce"])))

    def test_flow_and_sessions(self):
        t1, t2 = self._login(), self._login()
        self.assertEqual(self.srv.whoami(t1), "이순신")
        self.assertTrue(self.srv.logout(t1))
        self.assertIsNone(self.srv.whoami(t1))
        self.assertEqual(self.srv.whoami(t2), "이순신")
        self.assertEqual(self.srv.logout_everywhere("이순신"), 1)
        self.assertIsNone(self.srv.whoami(t2))
        for junk in (None, "", "x", 5, "0" * 64):
            self.assertIsNone(self.srv.whoami(junk))

    def test_replace_key(self):
        old, session = self.key, self._login()
        self.key = self.srv.replace_key("이순신")
        self.assertIsNone(self.srv.whoami(session))
        self.assertEqual(self.srv.whoami(self._login()), "이순신")
        with self.assertRaises(osf.ServerNotAuthentic):
            self._login(key=old)
        with self.assertRaises(osf.OsfError):
            self.srv.replace_key("김좌진")

    def test_key_replaced_during_login(self):
        """A login with the old key that is under way when the key changes must not leave a session."""
        put, sessions = self.srv.store.put, []

        def slow(kind, *a, **k):
            if kind == "sess":
                self.srv.replace_key("이순신")
                sessions.append(a[0])
            return put(kind, *a, **k)
        self.srv.store.put = slow
        self.assertIsNone(self._login())
        self.assertEqual(len(sessions), 1)
        self.assertIsNone(self.srv.store.get("sess", sessions[0]))

    def test_relayed_login(self):
        """A site that forwards every message between the user and the real server."""
        srv = osf.LoginServer(self.master, site="https://bank.example")
        key = srv.enroll("이순신")

        def via(site):
            c = osf.LoginClient("이순신", key, site)
            m = c.start()
            return srv.login(c.answer(srv.challenge(m["user"], m["nonce"])))
        self.assertIsNotNone(via("https://bank.example"))
        for site in ("https://evil.example", "http://bank.example", ""):
            with self.assertRaises(osf.ServerNotAuthentic):
                via(site)

    def test_takeover_unknown_user_and_garbage(self):
        with self.assertRaises(osf.AlreadyEnrolled):
            self.srv.enroll("이순신")
        with self.assertRaises(osf.ServerNotAuthentic):
            self._login(user="nobody")
        self.assertEqual(set(self.srv.challenge("nobody", "0" * 64)), set(self.srv.challenge("이순신", "0" * 64)))
        for junk in ({}, None, {"id": 1, "time": 2, "tag": 3}, {"id": "x", "time": True, "tag": ""},
                     {"id": "\ud800", "time": 2, "tag": "0" * 64}):
            self.assertIsNone(self.srv.login(junk))
        c = osf.LoginClient("이순신", osf.new_key())
        m = c.start()
        with self.assertRaises(osf.ServerNotAuthentic):
            c.answer({**self.srv.challenge(m["user"], m["nonce"]), "id": "\ud800"})

    def test_late_answer(self):
        srv = osf.LoginServer(self.master, delta_ms=100)
        k = srv.enroll("u")
        c = osf.LoginClient("u", k)
        a = c.answer(srv.challenge("u", c.start()["nonce"]))
        time.sleep(1.2)
        c2 = osf.LoginClient("u", k)
        self.assertIsNone(srv.login(a))
        self.assertIsNotNone(srv.login(c2.answer(srv.challenge("u", c2.start()["nonce"]))))

    def test_persistence_and_encryption_at_rest(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "osf.db")
            srv = osf.LoginServer(self.master, path)
            key = srv.enroll("이순신")
            tok = self._login(srv, key=key)
            srv.store.close()
            raw = b"".join(open(os.path.join(d, f), "rb").read() for f in os.listdir(d))
            self.assertNotIn(key.encode(), raw)
            self.assertNotIn(tok.encode(), raw)
            srv = osf.LoginServer(self.master, path)
            self.assertEqual(srv.whoami(tok), "이순신")
            self.assertIsNotNone(self._login(srv, key=key))
            srv.store.close()
            other = osf.LoginServer(osf.new_key(), path)          # wrong master key
            with self.assertRaises(Rejected):
                other.challenge("이순신", "0" * 64)
            other.store.close()

    def test_challenge_used_by_exactly_one_thread(self):
        with tempfile.TemporaryDirectory() as d:
            srv = osf.LoginServer(self.master, os.path.join(d, "x.db"))
            c = osf.LoginClient("u", srv.enroll("u"))
            a, got = c.answer(srv.challenge("u", c.start()["nonce"])), []
            ths = [threading.Thread(target=lambda: got.append(srv.login(a))) for _ in range(16)]
            [t.start() for t in ths]; [t.join() for t in ths]
            self.assertEqual(sum(x is not None for x in got), 1)
            srv.store.close()


class TestLink(unittest.TestCase):
    def setUp(self):
        self.k = osf.new_key()

    def test_both_suites_both_directions(self):
        for suite in [link.CLASSIC] + ([link.HYBRID] if link.HAVE_MLKEM else []):
            a, b = link.pair(self.k, "uav", "gcs", suite=suite)
            self.assertEqual(a.session, b.session)
            for i in range(50):
                self.assertEqual(b.open(a.seal(b"%d" % i)), b"%d" % i)
                self.assertEqual(a.open(b.seal(b"")), b"")

    def test_loss_and_reordering(self):
        a, b = link.pair(self.k, "x", "y")
        f = [a.seal(b"%d" % i) for i in range(600)]
        order = [i for i in range(600) if i % 3]
        random.shuffle(order)
        for i in order:
            self.assertEqual(b.open(f[i]), b"%d" % i)
        for i in order[:50]:
            with self.assertRaisesRegex(Rejected, "replay"):
                b.open(f[i])

    def test_wrong_clocks_do_not_matter(self):
        real = core.now_ms
        for skew in (-86_400_000, 3_600_000):
            b = osf.Link.connect(self.k, "b", "a")
            a = osf.Link.accept(self.k, "a", "b")

            def step(side, fn):
                link.now_ms = (lambda: real() + skew) if side is b else real
                try:
                    return fn()
                finally:
                    link.now_ms = real
            m, side = step(b, b.hello), a
            while m is not None:
                m = step(side, lambda: side.step(m))
                side = b if side is a else a
            self.assertEqual(a.channel.open(b.channel.seal(b"hi")), b"hi")
            self.assertEqual(b.channel.open(a.channel.seal(b"yo")), b"yo")
            self.assertLess(abs(a.channel.time() - b.channel.time()), 50)

    def test_clock_corrected_during_handshake(self):
        real = core.now_ms
        for jump in (-3000, 3000):
            for side_a in (True, False):
                b, a = osf.Link.connect(self.k, "b", "a", delta_ms=100), osf.Link.accept(self.k, "a", "b", delta_ms=100)
                m, side, n = b.hello(), a, 0
                try:
                    while m is not None:
                        n += 1
                        link.now_ms = (lambda: real() + jump) if n > 1 and (side is a) == side_a else real
                        m = side.step(m)
                        side = b if side is a else a
                finally:
                    link.now_ms = real
                self.assertEqual(a.channel.open(b.channel.seal(b"x")), b"x")
                self.assertEqual(b.channel.open(a.channel.seal(b"y")), b"y")

    def test_handshake_deadline(self):
        b, a = osf.Link.connect(self.k, "b", "a"), osf.Link.accept(self.k, "a", "b")
        m = a.step(b.hello())
        b._start -= link.HANDSHAKE_S
        with self.assertRaisesRegex(Rejected, "too long"):
            b.step(m)

    def test_wrong_key_identity_suite(self):
        cases = [(osf.new_key(), "a", "b", None), (self.k, "a", "c", None), (self.k, "z", "b", None)]
        if link.HAVE_MLKEM:
            cases.append((self.k, "a", "b", link.CLASSIC))        # downgrade refused
        for k, me, peer, suite in cases:
            with self.assertRaises(Rejected):
                osf.Link.accept(k, me, peer, suite=suite).step(osf.Link.connect(self.k, "b", "a").hello())
        with self.assertRaises(ValueError):
            osf.Link.connect(self.k, "a", "a")

    def test_every_handshake_message_is_protected(self):
        for target in range(6):
            for pos in range(0, 100, 7):
                b, a = osf.Link.connect(self.k, "b", "a"), osf.Link.accept(self.k, "a", "b")
                m, side, n = b.hello(), a, 0
                with self.assertRaises(Rejected, msg=(target, pos)):
                    while m is not None:
                        if n == target:
                            i = len(m) * pos // 100
                            m = m[:i] + bytes([m[i] ^ 1]) + m[i + 1:]
                        m = side.step(m)
                        side, n = (b if side is a else a), n + 1

    def test_peer_with_key_but_wrong_planet(self):
        """Knowing the key is not enough: the state must be predicted from the token just received."""
        for bad_step in (3, 6):
            b, a = osf.Link.connect(self.k, "b", "a"), osf.Link.accept(self.k, "a", "b")
            m, side, n = b.hello(), a, 1
            with self.assertRaisesRegex(Rejected, "prediction"):
                while m is not None:
                    m = side.step(m)
                    n += 1
                    if n == bad_step:                              # sealed correctly, content wrong
                        ks = b._hsB if n == 3 else keep
                        t = int(b._t1.t1)
                        m = b._seal(ks, n, f"{t + (n == 6) * 5}|" + "0" * 64).encode() if n == 3 else a._seal(ks, n, f"{b._t2.t1}|" + "0" * 64).encode()
                    keep = a._hsA or keep if n > 2 else None
                    side = b if side is a else a

    def test_token_with_altered_address(self):
        x = link.PlanetToken.create(self.k, "d", 1)
        with self.assertRaisesRegex(Rejected, "address"):
            link.PlanetToken.parse(("0" if x.info()[0] != "0" else "1") + x.info()[1:])

    def test_forward_secrecy_inputs(self):
        """Same key, two links: independent keys; the transcript plus the seed lacks the DH secret."""
        a, _ = link.pair(self.k, "x", "y")
        _, d = link.pair(self.k, "x", "y")
        with self.assertRaisesRegex(Rejected, "forged"):
            d.open(a.seal(b"m"))

    def test_expiry_staleness_and_rtt_limit(self):
        a, b = link.pair(self.k, "x", "y", active_ms=300, delta_ms=80)
        f = a.seal(b"m")
        time.sleep(0.1)
        with self.assertRaisesRegex(Rejected, "stale"):
            b.open(f)
        time.sleep(0.25)
        with self.assertRaises(osf.OsfError):
            a.seal(b"m")
        b, a = osf.Link.connect(self.k, "b", "a", max_rtt_ms=30), osf.Link.accept(self.k, "a", "b")
        with self.assertRaisesRegex(Rejected, "relay"):          # every message is delayed
            m, side = b.hello(), a
            while m is not None:
                time.sleep(0.02)
                m = side.step(m)
                side = b if side is a else a

    def test_peer_that_starts_late(self):
        """The first message waits while the peer boots; the clock estimate must not suffer."""
        b, a = osf.Link.connect(self.k, "b", "a", delta_ms=50), osf.Link.accept(self.k, "a", "b", delta_ms=50)
        m, side = b.hello(), a
        time.sleep(0.4)
        while m is not None:
            m = side.step(m)
            side = b if side is a else a
        self.assertLess(abs(a.channel.time() - b.channel.time()), 20)
        self.assertEqual(a.channel.open(b.channel.seal(b"x")), b"x")

    def test_planet_token_changes_every_connection_and_regenerates(self):
        t = core.now_ms()
        x, y = (link.PlanetToken.create(self.k, "dev", t) for _ in range(2))
        self.assertNotEqual(x[2:], y[2:])
        self.assertEqual(link.PlanetToken.parse(x.info()), x)
        self.assertEqual(link.PlanetToken.parse(x.info()).predict(t + 12345), x.predict(t + 12345))
        self.assertNotEqual(x.predict(t + 1), x.predict(t + 2))


class TestDefense(unittest.TestCase):
    def test_commands_jamming_attack_recovery(self):
        g, v = link.pair(osf.new_key(), "gcs", "uav")
        g = defense.CommandLink(g)
        for bad in (float("nan"), -1, 2 ** 60):
            with self.assertRaises(ValueError):
                defense.CommandLink(v, lost_after_ms=bad)
        v = defense.CommandLink(v, beat_ms=20, lost_after_ms=150, on_lost="return_home")
        r = v.receive(g.command("waypoint", {"lat": 37.5}))
        self.assertEqual((r.accepted, r.name, r.args), (True, "waypoint", {"lat": 37.5}))
        self.assertEqual(v.status().state, "ok")
        f = g.command("land")
        self.assertTrue(v.receive(f).accepted)
        self.assertEqual(v.receive(f).reason, "replay")
        for _ in range(10):
            self.assertFalse(v.receive(os.urandom(60)).accepted)
        self.assertEqual(v.status().state, "attack")
        time.sleep(0.2)                                          # jammed: nothing arrives
        s = v.status()
        self.assertEqual((s.state, s.action), ("lost", "return_home"))
        for _ in range(30):                                      # jamming ends: no new handshake needed
            self.assertTrue(v.receive(g.heartbeat()).accepted)
        self.assertNotEqual(v.status().state, "lost")

    def test_clock_guard(self):
        c = defense.ClockGuard()
        self.assertTrue(c.check())
        self.assertFalse(c.check(core.now_ms() + 5000))
        self.assertFalse(c.check(core.now_ms() + 5000))          # still wrong
        self.assertTrue(c.check())


class TestCoinPairingHarness(unittest.TestCase):
    def test_coin(self):
        k, v = osf.new_key(), coin.TxVerifier()
        s = coin.sign_tx(k, {"b": 1, "a": "x"})
        self.assertFalse(v.accept(k, {"a": "x", "b": 2}, s))
        self.assertTrue(v.accept(k, {"a": "x", "b": 1}, s))
        self.assertFalse(v.accept(k, {"a": "x", "b": 1}, s))
        with self.assertRaises(ValueError):
            coin.sign_tx(k, {"amount": [0.1]})
        for bad in ({"a": (1.5,)}, {1: 2}, {"a": {None: 1}}):
            with self.assertRaises(ValueError):
                coin.sign_tx(k, bad)
        deep = []
        for _ in range(100_000):
            deep = [deep]
        Pair = collections.namedtuple("Pair", "to amount")
        for bad in ({"amount": 1.5}, {"x": "\ud800"}, {"x": object()}, {"x": deep}, 1.5, {"x": SimpleCookie("amount=5")}, collections.Counter("a"), {"x": Pair("a", 5)}):
            self.assertFalse(v.accept(k, bad, s))
        for age in (-1, 2 ** 60):
            with self.assertRaises(ValueError):
                coin.TxVerifier(max_age_ms=age)
        plain = collections.OrderedDict(b=(1, 2), a=collections.defaultdict(int, x=1))
        self.assertEqual(coin.canonical_tx(plain), '{"a":{"x":1},"b":[1,2]}')
        for token in (b"osfs.1.2.3", None, 5, [], "\ud800"):
            self.assertFalse(osf.verify(k, "x", token) or coin.TxVerifier().accept(k, {"a": 1}, token))
        for bad in (-1, 2 ** 60, float("nan")):
            for make in (lambda: link.Link.connect(k, "a", "b", delta_ms=bad), lambda: link.Link.connect(k, "a", "b", active_ms=bad), lambda: link.Link.connect(k, "a", "b", max_rtt_ms=bad),
                         lambda: osf.LoginServer(k, session_ttl_ms=bad), lambda: osf.LoginServer(k, delta_ms=bad), lambda: osf.Meeting.request(k, "a", "b", "x", idle_ms=bad)):
                with self.assertRaises(ValueError):
                    make()
        v._purge = 0
        v.store.put("tx", "old", "1", -1)
        self.assertTrue(v.accept(k, {}, coin.sign_tx(k, {})))
        self.assertEqual(v.store.purge(), 0)                     # was removed by accept

    def test_threads(self):
        a, b = link.pair(osf.new_key(), "a", "b")
        frames, opened, twice = [], [], a.seal(b"once")
        def work():
            for _ in range(300):
                frames.append(a.seal(b"x"))
            try:
                opened.append(b.open(twice))
            except Rejected:
                pass
        ts = [threading.Thread(target=work) for _ in range(6)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual((len({f[2:10] for f in frames}), opened), (1800, [b"once"]))

    def test_pairing_and_mitm(self):
        for suite in [link.CLASSIC] + ([link.HYBRID] if link.HAVE_MLKEM else []):
            P = lambda r: osf.Pairing(r, suite=suite)

            def half(a, b):
                m4 = b.finish(a.reveal(b.reply(a.start())))
                a.complete(m4)
            a, b = P("a"), P("b")
            half(a, b)
            self.assertEqual((a.code, a.confirm()), (b.code, b.confirm()))
            a, evil_b, evil_a, b = P("a"), P("b"), P("a"), P("b")  # attacker in the middle
            half(a, evil_b); half(evil_a, b)
            c, c2, d = P("a"), P("a"), P("b")                      # A shows values it did not commit to
            c2.start()
            c2.reveal(d.reply(c.start()))
            with self.assertRaisesRegex(Rejected, "commitment"):
                d.finish(c2._ra.encode())
            c, d = P("a"), P("b")
            m4 = d.finish(c.reveal(d.reply(c.start())))
            with self.assertRaises(Rejected):                      # altered key confirmation
                c.complete(m4[:-1] + (b"0" if m4[-1:] != b"0" else b"1"))
            with self.assertRaises(osf.OsfError):
                c.confirm()
            self.assertNotEqual(a.confirm(), b.confirm())
            self.assertNotEqual(a.code, b.code)                    # wrong 1 time in 1,000,000

    def test_attack_harness_matches_documentation(self):
        for r in attack.run_all():
            self.assertTrue(r["as_documented"], r)


if __name__ == "__main__":
    unittest.main()
