"""Measurements for the paper. python measure.py <seconds per timing>  Prints JSON. Every number in the paper's tables comes from here."""
import json, os, platform, random, statistics as st, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../python/src"))
import osf
from osf.link import Link

SEC = float(sys.argv[1]) if len(sys.argv) > 1 else 1.0
def bench(f):
    f(); n, t0, xs = 0, time.perf_counter(), []
    while time.perf_counter() - t0 < SEC:
        a = time.perf_counter_ns(); f(); xs.append((time.perf_counter_ns() - a) / 1000)
    xs.sort()
    return {"median_us": round(st.median(xs), 1), "p95_us": round(xs[int(len(xs) * .95)], 1), "n": len(xs)}

def link(suite, **kw):
    k = osf.new_key()
    a, b = Link.connect(k, me="b", peer="a", suite=suite, **kw), Link.accept(k, me="a", peer="b", suite=suite, **kw)
    sizes, m, turn = [], a.hello(), b
    while m is not None:
        sizes.append(len(m)); m = turn.step(m); turn = a if turn is b else b
    return a.channel, b.channel, sizes

k = osf.Key.parse(osf.new_key()); msg = os.urandom(64); out = {"machine": platform.processor() or platform.machine(), "python": platform.python_version()}
import hmac, hashlib
out["hmac"] = bench(lambda: hmac.new(msg[:32], msg, hashlib.sha256).digest())
out["tag"] = bench(lambda: osf.tag(k, osf.now_ms() if hasattr(osf, "now_ms") else int(time.time() * 1000), "ab" * 16))
srv = osf.LoginServer(osf.new_key()); uk = srv.enroll("u")
def login():
    c = osf.LoginClient("u", uk); m = c.start(); assert srv.login(c.answer(srv.challenge(m["user"], m["nonce"])))
out["login"] = bench(login)
for s in ("X25519", "X25519MLKEM768"):
    out["handshake_" + s] = {**bench(lambda: link(s)), "bytes": link(s)[2]}
a, b, _ = link("X25519")
for n in (16, 256, 1024):
    d = os.urandom(n); fr = {}
    out[f"seal_{n}"] = bench(lambda: a.seal(d))
    q = []
    def op():
        if not q: q.extend(a.seal(d) for _ in range(500))
        return q.pop(0)
    xs = []
    for _ in range(int(3000 * SEC)):
        f = op(); t = time.perf_counter_ns(); b.open(f); xs.append((time.perf_counter_ns() - t) / 1000)
    xs.sort(); out[f"open_{n}"] = {"median_us": round(st.median(xs), 1), "p95_us": round(xs[int(len(xs) * .95)], 1), "n": len(xs), "overhead_bytes": len(a.seal(d)) - n}

# Loss, reordering and injected frames: does the channel keep working without a new handshake?
rnd, rows, N = random.Random(20261226), [], int(4000 * SEC)
for loss in (0, .1, .3, .5, .7, .9, .99):
    a, b, _ = link("X25519", delta_ms=60000)
    ok = lost = attacks = accepted = 0; seen = []; gap = longest = 0
    for i in range(N):
        f = a.seal(i.to_bytes(4, "big"))
        if rnd.random() < loss: lost += 1; gap += 1; longest = max(longest, gap); continue
        gap = 0; assert int.from_bytes(b.open(f), "big") == i; ok += 1; seen.append(f)
        for kind in ("replay", "flip", "forge"):
            attacks += 1; x = bytearray(rnd.choice(seen[-50:]) if kind == "replay" else a.seal(b"zzzz") if kind == "flip" else f)
            if kind == "flip": x[rnd.randrange(len(x))] ^= 1 << rnd.randrange(8)
            if kind == "forge": x[2:10] = (10**6 + i * 3).to_bytes(8, "big"); x[18:] = rnd.randbytes(len(x) - 18)
            try: b.open(bytes(x)); accepted += 1
            except osf.Rejected: pass
    rows.append({"loss": loss, "sent": N, "delivered": ok, "lost": lost, "longest_outage": longest, "attacks": attacks, "accepted_attacks": accepted})
out["loss"] = rows
# Clock offsets between the two devices are irrelevant: link time is measured in the handshake.
off = []
real = time.time
import osf.link as L
for h in (0, 1, 60, 3600, 86400 * 365):
    k2 = osf.new_key(); A, B = Link.connect(k2, me="b", peer="a"), Link.accept(k2, me="a", peer="b"); m, turn = A.hello(), B
    names = [n for n in ("now_ms",) if hasattr(L, n)]; orig = {n: getattr(L, n) for n in names}
    while m is not None:
        for n in names: setattr(L, n, (lambda o=orig[n]: o() + (h * 1000 if turn is A else 0)))
        m = turn.step(m); turn = A if turn is B else B
    for n in names: setattr(L, n, orig[n])
    off.append({"offset_s": h, "patched": bool(names), "opens": B.channel.open(A.channel.seal(b"x")) == b"x", "link_time_difference_ms": abs(A.channel.time() - B.channel.time()), "rtt_ms": round(A.rtt_ms, 2)})
out["clock"] = off
print(json.dumps(out, indent=1))
