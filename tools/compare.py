"""One act (a request and its result) by an OSF meeting, by TLS 1.3 with a pre-shared key, and by Noise with a pre-shared key,
between two parties in one process: messages, bytes, and computing time of both sides together.

    pip install cryptography noiseprotocol
    python tools/compare.py                 needs Python 3.13 or later for TLS with a pre-shared key; prints JSON

For TLS and Noise a new connection is made for the act and dropped afterwards. The bytes are those handed to the transport. The
times compare programs and not only protocols: TLS is OpenSSL, written in C; the other two are Python programs that call the
`cryptography` package."""
import json, os, platform, ssl, statistics as st, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../python/src"))
import osf

REQUEST, RESULT, PSK = b"transfer 100 to 7012", b"done", os.urandom(32)

def meeting():
    key = meeting.key
    b, a = osf.Meeting.request(key, "phone", "door", "transfer", REQUEST, suite="X25519"), osf.Meeting.accept(key, "door", "phone", {"transfer"}, suite="X25519")
    sizes, m, turn = [], b.start(), a
    while m is not None:
        sizes.append(len(m)); m = turn.step(m); turn = b if turn is a else a
    assert a.data == REQUEST
    m = a.finish(RESULT); sizes.append(len(m)); assert b.hear(m) == RESULT and not a.alive and not b.alive
    return sizes
meeting.key = osf.new_key()

def contexts():
    c, s = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
    for x in (c, s): x.minimum_version = ssl.TLSVersion.TLSv1_3
    c.set_psk_client_callback(lambda hint: ("phone", PSK)); s.set_psk_server_callback(lambda who: PSK if who == "phone" else b"")
    s.num_tickets = 0                                                       # no tickets: the connection serves one act
    return c, s

def tls(ctx):
    ci, co, si, so = (ssl.MemoryBIO() for _ in range(4))                    # co -> si, so -> ci
    c, s = ctx[0].wrap_bio(ci, co), ctx[1].wrap_bio(si, so, server_side=True)
    sizes, ready = [], [False, False]
    def move(a, b):
        d = a.read()
        if d: sizes.append(len(d)); b.write(d)
    def hand(i, x):
        if not ready[i]:
            try: x.do_handshake(); ready[i] = True
            except ssl.SSLWantReadError: pass
    hand(0, c); move(co, si); hand(1, s); move(so, ci); hand(0, c)
    c.write(REQUEST); move(co, si); hand(1, s); assert all(ready) and s.read() == REQUEST       # Finished and request in one flight
    s.write(RESULT); move(so, ci); assert c.read() == RESULT
    tls.used = c.version(), c.cipher()[0]
    return sizes

def noise():
    from noise.connection import Keypair, NoiseConnection
    c, s = (NoiseConnection.from_name(b"Noise_NNpsk0_25519_AESGCM_SHA256") for _ in range(2))
    for x in (c, s): x.set_psks(PSK); x.set_prologue(b"phone|door")
    c.set_as_initiator(); s.set_as_responder(); c.start_handshake(); s.start_handshake()
    m1 = c.write_message(); s.read_message(m1); m2 = s.write_message(); c.read_message(m2)
    m3 = c.encrypt(REQUEST); assert s.decrypt(m3) == REQUEST
    m4 = s.encrypt(RESULT); assert c.decrypt(m4) == RESULT
    return [len(m) for m in (m1, m2, m3, m4)]

def bench(f, sec=float(os.environ.get("SECONDS_EACH", 5))):
    f(); xs, t0 = [], time.perf_counter()
    while time.perf_counter() - t0 < sec:
        a = time.perf_counter_ns(); f(); xs.append((time.perf_counter_ns() - a) / 1000)
    xs.sort(); return {"median_us": round(st.median(xs)), "p95_us": round(xs[int(len(xs) * .95)]), "n": len(xs)}

if __name__ == "__main__":
    out = {"cpu": platform.processor(), "system": platform.platform(), "python": platform.python_version(), "openssl": ssl.OPENSSL_VERSION}
    ways = {"osf meeting": meeting, "noise NNpsk0": noise}
    if ssl.HAS_PSK if hasattr(ssl, "HAS_PSK") else False:
        ctx = contexts(); ways["tls 1.3 psk"] = lambda: tls(ctx)
    for name, f in ways.items():
        try: sizes = f()
        except ImportError as e: print(f"{name} left out: {e}", file=sys.stderr); continue
        out[name] = {"messages": len(sizes), "bytes": sizes, "total": sum(sizes), **bench(f)}
    if hasattr(tls, "used"): out["tls 1.3 psk"]["cipher"] = tls.used
    print(json.dumps(out, indent=1))
