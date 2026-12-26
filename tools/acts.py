"""Measurements of meetings (spec section 10) and storage planets (section 11) in the paper. Uses only the library's public functions.

    python acts.py quick <file for a storage planet>    prints JSON, about two minutes
    python acts.py long 1800                            one act that lasts 1800 s, in real time
"""
import hashlib, io, json, os, platform, random, statistics as st, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../python/src"))
import osf
from osf import Meeting, Rejected, OsfError

def run(key, act="open", data=b"", suite="X25519", tape=None, **kw):
    b, a = Meeting.request(key, "phone", "door", act, data, suite=suite, **kw), Meeting.accept(key, "door", "phone", {"open", "talk"}, suite=suite, **kw)
    m, turn = b.start(), a
    while m is not None:
        if tape is not None: tape.append(m)
        m = turn.step(m); turn = b if turn is a else a
    return b, a

def refused(f):
    try: f()
    except (Rejected, OsfError): return True
    return False

def bench(f, sec=3.0):
    f(); xs, t0 = [], time.perf_counter()
    while time.perf_counter() - t0 < sec:
        a = time.perf_counter_ns(); f(); xs.append((time.perf_counter_ns() - a) / 1000)
    xs.sort(); return {"median_us": round(st.median(xs)), "p95_us": round(xs[int(len(xs) * .95)]), "n": len(xs)}

def quick(path):
    out, key, rnd = {"cpu": platform.processor(), "python": platform.python_version()}, osf.new_key(), random.Random(20261227)
    for suite in ("X25519", "X25519MLKEM768"):
        def act():
            b, a = run(key, suite=suite); b.hear(a.finish(b"done"))
        tape = []; b, a = run(key, suite=suite, tape=tape); last = a.finish(b"done"); b.hear(last)
        out["act_" + suite] = {**bench(act), "bytes": [len(m) for m in tape] + [len(last)], "total": sum(map(len, tape)) + len(last)}
    srv = osf.LoginServer(osf.new_key(), site="https://example.com"); uk = srv.enroll("u")
    def login():
        u, s = Meeting.request(uk, "u", "https://example.com", "login", suite="X25519"), srv.meet("u"); m = u.start()
        while not s.ready:
            m = s.step(m)
            if m is not None: m = u.step(m)
        assert srv.session(s); u.hear(s.finish())
    out["login"] = bench(login)

    # 1. Every act has its own two planets. 2. What was recorded in one act is worthless in the next.
    seen, n, tried, no, old = set(), 20000, 0, 0, []
    for i in range(n):
        tape = []; b, a = run(key, tape=tape); seen.update(a.planets)
        if old and i % 10 == 0:
            for m in old: tried += 2; no += refused(lambda: a.hear(m)) + refused(lambda: b.hear(m))
            # and into a new handshake, at each step
            for j in range(0, 7, 2):
                x = Meeting.accept(key, "door", "phone", {"open"}, suite="X25519"); y = Meeting.request(key, "phone", "door", "open", suite="X25519")
                m, turn, k = y.start(), x, 0
                while k < j: m = turn.step(m); turn = y if turn is x else x; k += 1
                if j == 0: x.step(old[0]); tried += 1; no += refused(lambda: x.step(old[2]))      # message 1 is answered, nothing more
                else: tried += 1; no += refused(lambda: turn.step(old[j]))
            assert a.alive and b.alive
        last = a.finish(b"done"); b.hear(last); assert not a.alive and not b.alive
        tried += 2; no += refused(lambda: a.hear(tape[-1])) + refused(lambda: b.hear(last)); old = tape + [last]
    out["fresh"] = {"acts": n, "planets": 2 * n, "distinct": len(seen), "replayed": tried, "refused": no}

    # One flipped bit in any of messages 1 to 7: the act is never carried out.
    t = ok = 0
    for i in range(3500):
        j = i % 7; b, a = Meeting.request(key, "phone", "door", "open", suite="X25519"), Meeting.accept(key, "door", "phone", {"open"}, suite="X25519")
        m, turn = b.start(), a; t += 1
        try:
            for k in range(7):
                if k == j: x = bytearray(m); x[rnd.randrange(len(x))] ^= 1 << rnd.randrange(8); m = bytes(x)
                m = turn.step(m); turn = b if turn is a else a
        except (Rejected, OsfError): pass
        ok += not a.ready
    out["flipped"] = {"tried": t, "refused": ok}

    # Guesses of the value that depends on the planet's position, against one act that stays alive
    b, a = run(key, "talk", delta_ms=600000); good, g, no = b.say(b"x"), 100000, 0; t0 = time.perf_counter()
    for i in range(g): no += refused(lambda: a.hear(good[:-16] + os.urandom(16)))
    out["guess"] = {"tried": g, "refused": no, "seconds": round(time.perf_counter() - t0, 1), "act_still_works": a.hear(good) == b"x"}
    other = 0
    for i in range(2000):
        a = Meeting.accept(key, "door", "phone", {"open"}, suite="X25519"); other += refused(lambda: a.step(Meeting.request(osf.new_key(), "phone", "door", "open", suite="X25519").start()))
    out["other_key"] = {"tried": 2000, "refused": other}

    if path:
        size, blk = 4_300_000_000, os.urandom(1 << 20)
        class Src:                                              # 4.3 GB made as it is read, hashed on the way
            def __init__(s): s.left, s.i, s.h, s.buf = size, 0, hashlib.sha256(), b""
            def read(s, n=-1):
                n = min(n, s.left); s.i += 1; s.left -= n; d = (s.i.to_bytes(8, "big") + blk[8:])[:n]; s.h.update(d); return d
        space = osf.Space(100 * 10**12); p = space.create(size, 8 * 3600_000, "ET"); src = Src(); t0 = time.perf_counter()
        with open(path, "wb") as f: p.pack(src, f)
        t1 = time.perf_counter()
        with open(path, "rb") as f:
            v = osf.Visitor(f); ask, own = v.meeting(key, "ET", "owner"), p.meeting(key, "owner"); m, turn = ask.start(), own
            while m is not None: m = turn.step(m); turn = ask if turn is own else own
            h = hashlib.sha256()
            for i in range(v.pieces): h.update(v.read(ask, i, p.answer(own, v.ask(ask, i))))
            t2 = time.perf_counter()
            real = osf.storage.now_ms; osf.storage.now_ms = lambda: real() + 8 * 3600_000        # eight hours later
            gone = refused(lambda: v.read(ask, 0, p.answer(own, v.ask(ask, 0)))); osf.storage.now_ms = real
        out["storage"] = {"bytes": size, "file": os.path.getsize(path), "pieces": v.pieces, "radius": round(p.radius, 1), "pack_s": round(t1 - t0, 1), "view_s": round(t2 - t1, 1), "same": h.digest() == src.h.digest(), "refused_after_8h": gone, "space_back": space.free == 10**14}
        os.remove(path)
    print(json.dumps(out, indent=1))

def long(sec):
    key = osf.new_key(); b, a = run(key, "talk"); mine, t0, n, bad = a.planets, time.monotonic(), 0, 0
    while time.monotonic() - t0 < sec:
        for x, y in ((a, b), (b, a)):
            f = x.say(n.to_bytes(8, "big")); assert y.hear(f) == n.to_bytes(8, "big"); n += 1; bad += refused(lambda: y.hear(f))
        assert a.planets == b.planets == mine and a.alive and b.alive; time.sleep(1)
    f = a.finish(b"end"); b.hear(f)
    print(json.dumps({"seconds": round(time.monotonic() - t0), "messages": n, "repeated_and_refused": bad, "both_gone": not a.alive and not b.alive, "refused_after_end": refused(lambda: b.hear(f)) and refused(lambda: a.say(b"x"))}))

quick(sys.argv[2] if len(sys.argv) > 2 else None) if sys.argv[1] == "quick" else long(float(sys.argv[2]))
