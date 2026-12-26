import copy
import io
import os
import pickle
import time
import unittest
from unittest import mock

import osf
from osf import Meeting, OsfError, Rejected, link, meeting, storage
from osf.meeting import meet


class Clock:
    """Moves the monotonic clock of both modules forward without waiting."""
    def __init__(self): self.skip = 0.0
    def monotonic(self): return time.monotonic() + self.skip


class TestMeeting(unittest.TestCase):
    def setUp(self):
        self.k = osf.new_key()

    def test_every_act_has_its_own_two_planets(self):
        ms = [meet(osf.new_key(), "이순신", "김좌진", "대화"), meet(self.k, "이순신", "정문", "열기"), meet(self.k, "이순신", "정문", "열기")]
        for b, a in ms:
            self.assertEqual(b.planets, a.planets)
            self.assertTrue(a.ready and b.ready and a.alive and b.alive)
        self.assertEqual(len({p for b, _ in ms for p in b.planets}), 6)
        f = ms[1][0].say("x")
        for other in (ms[0][1], ms[2][1]):
            with self.assertRaisesRegex(Rejected, "forged"):
                other.hear(f)
            self.assertTrue(other.alive)                 # a wrong message does not end somebody else's act
        self.assertEqual(ms[1][1].hear(f), b"x")

    def test_one_use(self):
        b, a = meet(self.k, "이순신", "은행", "송금", '{"amount":500}')
        self.assertEqual((a.act, a.data), ("송금", b'{"amount":500}'))
        spare = b.say("again")
        done = a.finish("완료")
        self.assertFalse(a.alive)
        self.assertEqual(b.hear(done).decode(), "완료")
        self.assertFalse(b.alive)
        for f in (lambda: a.hear(spare), lambda: b.hear(done), lambda: b.say("x"), lambda: a.finish(), lambda: b.step(b"")):
            with self.assertRaisesRegex(Rejected, "gone"):
                f()

    def test_one_altered_character(self):
        """Every character of messages 1 to 7, a few per meeting: change of case, of one bit, and spaces."""
        k, spot = osf.Key.parse(self.k), 0
        for n in range(700):
            b, a = Meeting.request(k, "b", "a", "x", suite="X25519"), Meeting.accept(k, "a", "b", {"x"}, suite="X25519")
            m, turn, at = b.start(), a, n % 7
            with self.assertRaises((Rejected, OsfError), msg=str(n)):
                for i in range(7):
                    if i == at:
                        spot, x = spot + 13, bytearray(m)
                        j = next((j for j in range(spot % len(x), len(x)) if 97 <= x[j] <= 102), len(x) - 1)
                        kind = n // 7 % 3
                        x[j] ^= 32 if kind == 0 else 1
                        m = bytes(x) if kind < 2 or at not in (2, 3, 4, 5) else m[:2] + b" " + m[2:]
                    m, turn = turn.step(m), b if turn is a else a
                raise AssertionError(f"accepted: message {at + 1}, kind {n // 7 % 3}")
            self.assertFalse(a.ready)

    def test_nothing_is_kept_after_the_end(self):
        b, a = meet(self.k, "b", "a", "x")
        ca, cb = a._ch, b._ch
        b.hear(a.finish())
        for m, c in ((a, ca), (b, cb)):
            self.assertIsNone(m._link)
            self.assertEqual([c._tk, c._rk, c._tt, c._rt], [None] * 4)

    def test_same_planets_for_the_whole_act(self):
        clock = Clock()
        with mock.patch.object(meeting, "time", clock), mock.patch.object(link, "time", clock):
            b, a = meet(self.k, "이순신", "김좌진", "대화")
            planets = b.planets
            for i in range(1800):                        # 30 minutes, one message a second each way
                self.assertEqual(a.hear(b.say(str(i))), str(i).encode())
                self.assertEqual(b.hear(a.say(str(i))), str(i).encode())
                clock.skip += 1
            self.assertEqual((a.planets, b.planets), (planets, planets))
            last = b.say("late")
            clock.skip += 61                             # the peer went silent
            self.assertFalse(a.alive)
            with self.assertRaisesRegex(Rejected, "gone"):
                a.hear(last)
            b, a = meet(self.k, "b", "a", "x", idle_ms=None, active_ms=300_000)
            clock.skip += 299
            self.assertTrue(a.alive)
            clock.skip += 2
            self.assertFalse(a.alive or b.alive)

    def test_recorded_meeting_is_useless(self):
        def run(accept):
            b, log, turn = Meeting.request(self.k, "b", "a", "open"), [], accept
            m = b.start()
            while m is not None:
                log.append(m)
                m = turn.step(m)
                turn = b if turn is accept else accept
            return log
        log = run(Meeting.accept(self.k, "a", "b", {"open"}))
        self.assertEqual(len(log), 7)
        door = Meeting.accept(self.k, "a", "b", {"open"})
        door.step(log[0])                                # anybody can repeat the first message
        with self.assertRaises(Rejected):
            door.step(log[2])
        self.assertFalse(door.ready)
        with self.assertRaisesRegex(Rejected, "gone"):
            door.step(log[2])

    def test_wrong_partner_or_act(self):
        for key, me, act in ((osf.new_key(), "b", "open"), (self.k, "c", "open"), (self.k, "b", "admin")):
            b, a = Meeting.request(key, me, "a", act), Meeting.accept(self.k, "a", "b", {"open"})
            m, turn = b.start(), a
            with self.assertRaises(Rejected):
                while m is not None:
                    m = turn.step(m)
                    turn = b if turn is a else a
            self.assertFalse(a.alive or a.ready)
            self.assertIsNone(a._link)

    def test_garbage_does_not_end_it(self):
        b, a = meet(self.k, "b", "a", "x")
        for _ in range(200):
            with self.assertRaises(Rejected):
                a.hear(os.urandom(60))
        self.assertEqual(a.hear(b.say("still here")), b"still here")

    def test_deep_or_long_messages(self):
        for n in (100, 4000, 16_000, 20_000, 200_000, 3_000_000):
            for x in (b"[" * n, b'{"m":' * n):
                with self.assertRaises(Rejected):
                    Meeting.accept(self.k, "a", "b", {"x"}).step(x)
                b = Meeting.request(self.k, "b", "a", "x"); b.start()
                with self.assertRaises(Rejected):
                    b.step(x)
                self.assertFalse(b.alive)
                with self.assertRaises(Rejected):
                    osf.Pairing("b").reply(x)

    def test_misuse(self):
        with self.assertRaises(ValueError):
            Meeting.request(self.k, "b", "a", "")
        with self.assertRaises(ValueError):
            Meeting.request(self.k, "b", "a", "가" * 22)
        with self.assertRaises(TypeError):
            Meeting.accept(self.k, "a", "b", "open")
        with self.assertRaises(OsfError):
            Meeting.request(self.k, "b", "a", "x").say("early")


class TestLoginByMeeting(unittest.TestCase):
    SITE = "https://bank.example"

    def setUp(self):
        self.s = osf.LoginServer(osf.new_key(), site=self.SITE)
        self.k = self.s.enroll("이순신")

    def go(self, key=None, user="이순신", at=SITE, act="login", acts=("login",)):
        b, a = Meeting.request(key or self.k, user, at, act, suite="X25519"), self.s.meet(user, acts)
        m, turn = b.start(), a
        while m is not None:
            m, turn = turn.step(m), (b if turn is a else a)
        t = self.s.session(a)
        b.hear(a.finish())
        self.assertFalse(a.alive or b.alive)
        self.assertIsNone(self.s.session(a))
        return t

    def test_login(self):
        self.assertEqual(self.s.whoami(self.go()), "이순신")
        self.assertIsNone(self.go(act="transfer", acts={"transfer"}))

    def test_refused(self):
        for bad in ({"key": osf.new_key()}, {"user": "김좌진"}, {"at": "https://evil.example"}, {"act": "transfer"}):
            with self.assertRaises(Rejected):
                self.go(**bad)
        for user in (None, "", "a|b", "\ud800", self.SITE):
            with self.assertRaises(Rejected):
                self.s.meet(user)
        with self.assertRaises(OsfError):
            osf.LoginServer(osf.new_key()).meet("x")

    def test_names(self):
        for user in ("", "a|b", "a\nb", "x" * 129, "\ud800", self.SITE):      # whoever can be enrolled can also log in
            with self.assertRaises(ValueError):
                self.s.enroll(user)
        k = self.s.enroll("가" * 128)
        self.assertEqual(self.s.whoami(self.go(key=k, user="가" * 128)), "가" * 128)

    def test_expired_sessions_are_removed(self):
        with mock.patch.object(self.s, "session_ttl_ms", -1):
            for _ in range(3):
                self.go()
        t = self.go()
        self.assertEqual(self.s.whoami(t), "이순신")
        self.assertEqual(self.s.store._db.execute("select count(*) from osf where kind='sess'").fetchone()[0], 1)

    def test_key_replaced_during_login(self):
        put = self.s.store.put
        def hook(kind, *a, **kw):
            if kind == "sess":
                self.s.replace_key("이순신")
            return put(kind, *a, **kw)
        with mock.patch.object(self.s.store, "put", hook):
            self.assertIsNone(self.go())
        with self.assertRaises(Rejected):
            self.go()


class TestStorage(unittest.TestCase):
    def setUp(self):
        self.k, self.data = osf.new_key(), os.urandom(storage.PIECE * 2 + 1234)
        self.p = osf.StoragePlanet(len(self.data), 8 * 3600_000, "ET")
        self.out = io.BytesIO()
        self.assertEqual(self.p.pack(io.BytesIO(self.data), self.out), len(self.data))

    def visit(self, who="ET", key=None, planet=None, out=None):
        v = osf.Visitor(io.BytesIO(out or self.out.getvalue()))
        b, a = v.meeting(key or self.k, who, "이순신"), (planet or self.p).meeting(self.k, "이순신")
        m, turn = b.start(), a
        while m is not None:
            m = turn.step(m)
            turn = b if turn is a else a
        return v, b, a

    def read(self, v, b, a, i, planet=None):
        return v.read(b, i, (planet or self.p).answer(a, v.ask(b, i)))

    def test_whole_and_part(self):
        v, b, a = self.visit()
        self.assertEqual(b"".join(self.read(v, b, a, i) for i in range(v.pieces)), self.data)
        self.assertEqual(self.read(v, b, a, 1), self.data[storage.PIECE:2 * storage.PIECE])

    def test_gone_after_its_life(self):
        v, b, a = self.visit()
        self.read(v, b, a, 0)
        with mock.patch.object(storage, "now_ms", lambda: self.p.born + self.p.life_ms):
            with self.assertRaisesRegex(Rejected, "gone"):
                self.read(v, b, a, 1)
        self.assertFalse(self.p.alive)                   # turning the clock back does not help
        self.assertIsNone(self.p._seed)
        with self.assertRaises(Rejected):
            self.read(*self.visit(), 0)

    def test_only_the_recipient(self):
        for kw in ({"who": "other"}, {"key": osf.new_key()}):
            with self.assertRaises(Rejected):
                self.visit(**kw)

        # The file, and so the id, may be public: another partner of the owner must not get the keys.
        for who in ("김좌진", "ET"):
            b, a = meet(self.k, who, "이순신", storage.ACT, self.p.id)
            v = osf.Visitor(io.BytesIO(self.out.getvalue()))
            if who == "ET":
                self.assertEqual(self.read(v, b, a, 0), self.data[:storage.PIECE])
            else:
                with self.assertRaisesRegex(Rejected, "malformed"):
                    self.p.answer(a, v.ask(b, 0))
                self.assertFalse(a.alive)

    def test_one_plaintext_per_key(self):
        p = osf.StoragePlanet(10, 1000, "ET")
        with self.assertRaisesRegex(OsfError, "before saving"):
            p.save(self.k)
        q = osf.StoragePlanet.load(self.k, self.p.save(self.k))
        with self.assertRaisesRegex(OsfError, "already"):
            q.pack(io.BytesIO(b"x"), io.BytesIO())

    def test_no_second_copy_with_the_same_keys(self):
        for copy_it in (copy.copy, copy.deepcopy, pickle.dumps):
            with self.assertRaisesRegex(OsfError, "copied"):
                copy_it(osf.StoragePlanet(10, 1000, "ET"))

    def test_whole_numbers_and_names(self):
        p = osf.StoragePlanet(1e3, 8 * 3600 * 1e3, "ET")
        p.pack(io.BytesIO(b"x"), io.BytesIO())
        self.assertIn("[1000, 28800000, ", osf.decrypt_text(self.k, p.save(self.k), "storage-planet"))
        for a in ((-1, 1, "ET"), (1.5, 1, "ET"), (1, 0.5, "ET"), (1, float("inf"), "ET"), (float("nan"), 1, "ET"), (1, 1, ""), (1, 1, "a|b"),
                  (1, 1, "a\nb"), (1, 1, "\ud800"), (1 << 53, 1, "ET")):
            with self.assertRaises(ValueError):
                osf.StoragePlanet(*a)

    def test_clock_set_back_during_its_life(self):
        with mock.patch.object(storage.time, "monotonic", lambda: self.p._end):
            self.assertFalse(self.p.alive)

    def test_altered_truncated_or_other_file(self):
        x = bytearray(self.out.getvalue()); x[100] ^= 1
        cut = self.out.getvalue()[:24 + 2 * (storage.PIECE + 16)]
        v, b, a = self.visit(out=bytes(x))
        with self.assertRaises(Rejected):
            self.read(v, b, a, 0)
        v, b, a = self.visit(out=cut)
        with self.assertRaises(Rejected):
            self.read(v, b, a, 1)
        other = osf.StoragePlanet(10, 1000, "ET")
        v, b, a = self.visit()
        with self.assertRaises(Rejected):
            self.read(v, b, a, 0, other)

    def test_size_space_and_reload(self):
        small = osf.StoragePlanet(10, 1000, "ET")
        with self.assertRaisesRegex(OsfError, "too small"):
            small.pack(io.BytesIO(b"x" * 11), io.BytesIO())
        with self.assertRaisesRegex(OsfError, "already"):
            self.p.pack(io.BytesIO(b""), io.BytesIO())
        s = osf.Space(100)
        p = s.create(60, 1000, "ET")
        with self.assertRaisesRegex(OsfError, "space"):
            s.create(41, 1000, "ET")
        p.end()
        self.assertEqual(s.free, 100)
        self.assertAlmostEqual(osf.StoragePlanet(10**14, 1, "ET").radius, 28794, 0)
        q = osf.StoragePlanet.load(self.k, self.p.save(self.k))
        v, b, a = self.visit(planet=q)
        self.assertEqual(self.read(v, b, a, 2, q), self.data[2 * storage.PIECE:])
        t = self.p.save(self.k)
        with mock.patch.object(storage, "now_ms", lambda: self.p.born + self.p.life_ms):
            with self.assertRaisesRegex(Rejected, "gone"):
                osf.StoragePlanet.load(self.k, t)

    def test_empty(self):
        p, out = osf.StoragePlanet(0, 1000, "ET"), io.BytesIO()
        p.pack(io.BytesIO(b""), out)
        v, b, a = self.visit(planet=p, out=out.getvalue())
        self.assertEqual(self.read(v, b, a, 0, p), b"")


if __name__ == "__main__":
    unittest.main()
