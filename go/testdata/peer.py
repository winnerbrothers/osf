"""Python side of interop_test.go: reads [operation, arguments...] as one JSON line, answers {"ok": ...} or {"error": name}."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../python/src"))
import osf  # noqa: E402
from osf import coin  # noqa: E402

srv = osf.LoginServer(osf.new_key(), site="https://example.com")
cl = ln = mt = None


def start(user, key):
    global cl
    cl = osf.LoginClient(user, key, "https://example.com")
    return cl.start()


def link(role, key, me, peer, suite):
    global ln
    ln = getattr(osf.Link, role)(key, me, peer, suite=suite or None)
    return ln.suite


def step(m):
    r = ln.step(bytes.fromhex(m))
    return None if r is None else r.hex()


def meeting(role, key, me, peer, act, data, suite):
    global mt
    if role == "request":
        mt = osf.Meeting.request(key, me, peer, act, data, suite=suite)
    else:
        mt = osf.Meeting.accept(key, me, peer, {act}, suite=suite)


def mstep(m):
    r = mt.step(bytes.fromhex(m))
    return None if r is None else r.hex()


def mstate():
    return {"ready": mt.ready, "alive": mt.alive, "act": mt.act, "data": mt.data.decode(), "planets": mt.planets}


OPS = {
    "enroll": srv.enroll, "challenge": lambda h: srv.challenge(h["user"], h["nonce"]), "login": srv.login, "whoami": srv.whoami,
    "start": start, "answer": lambda c: cl.answer(c), "link": link, "hello": lambda: ln.hello().hex(), "step": step,
    "seal": lambda s: ln.channel.seal(s.encode()).hex(), "open": lambda f: ln.channel.open(bytes.fromhex(f)).decode(),
    "session": lambda: ln.channel.session, "canonical": lambda s: coin.canonical_tx(json.loads(s)), "sign_tx": lambda k, s: coin.sign_tx(k, json.loads(s)),
    "meeting": meeting, "mstart": lambda: mt.start().hex(), "mstep": mstep, "mstate": mstate, "say": lambda s: mt.say(s).hex(),
    "hear": lambda f: mt.hear(bytes.fromhex(f)).decode(), "finish": lambda s: mt.finish(s).hex(),
}
for line in sys.stdin.buffer:
    op, *a = json.loads(line)
    try:
        r = {"ok": OPS[op](*a)}
    except osf.OsfError as e:
        r = {"error": str(e)}
    print(json.dumps(r), flush=True)
