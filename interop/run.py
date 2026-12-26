"""Every language with every other: device links, login, data exchange. python interop/run.py"""
import itertools
import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "python", "src"))
import osf  # noqa: E402

LANG = {"python": [sys.executable, "peer.py"], "php": ["php", "peer.php"], "js": ["node", "peer.mjs"]}
if os.environ.get("OSF_C_PEER"):                         # built from interop/peer.c
    LANG["c"] = [os.environ["OSF_C_PEER"]]
CALL = {"python": [sys.executable, "call.py"], "php": ["php", "call.php"], "js": ["node", "call.mjs"]}


def link(pair):
    a, b = pair
    k = osf.new_key()
    r1, w1 = os.pipe()
    r2, w2 = os.pipe()
    pa = subprocess.Popen(LANG[a] + ["connect", k, "dev-1", "기지"], cwd=HERE, stdin=r2, stdout=w1, stderr=subprocess.PIPE)
    pb = subprocess.Popen(LANG[b] + ["accept", k, "기지", "dev-1"], cwd=HERE, stdin=r1, stdout=w2, stderr=subprocess.PIPE)
    [os.close(f) for f in (r1, w1, r2, w2)]
    ea, eb = pa.communicate(timeout=50)[1].decode(), pb.communicate(timeout=50)[1].decode()
    good = pa.returncode == pb.returncode == 0 and ea.startswith("ok") and ("c" in pair or ea.split()[1] == eb.split()[1])
    return good, f"link {a} -> {b}", "" if good else ea + eb


RUN = {"python": [sys.executable], "php": ["php"], "js": ["node"]}
EXT = {"python": ".py", "php": ".php", "js": ".mjs"}
MEET = {n: RUN[n] + ["meet" + EXT[n]] for n in RUN}
if os.environ.get("OSF_C_MEET"):                         # built from interop/meet.c
    MEET["c"] = [os.environ["OSF_C_MEET"]]


def talk(first, second):
    """Connect the two programs with pipes; both must end with the same "ok ..." line."""
    r1, w1 = os.pipe()
    r2, w2 = os.pipe()
    pa = subprocess.Popen(first, cwd=HERE, stdin=r2, stdout=w1, stderr=subprocess.PIPE)
    pb = subprocess.Popen(second, cwd=HERE, stdin=r1, stdout=w2, stderr=subprocess.PIPE)
    [os.close(f) for f in (r1, w1, r2, w2)]
    ea, eb = pa.communicate(timeout=50)[1].decode(), pb.communicate(timeout=50)[1].decode()
    good = pa.returncode == pb.returncode == 0 and ea.startswith("ok ") and ea == eb
    return good, "" if good else ea + eb


def meet(pair):
    a, b = pair
    k = osf.new_key()
    good, info = talk(MEET[a] + ["request", k, "이순신", "정문"], MEET[b] + ["accept", k, "정문", "이순신"])
    return good, f"meeting {a} -> {b}", info


def store(pair):
    a, b = pair
    k = osf.new_key()
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "f")
        own = RUN[a] + ["store" + EXT[a], "own", k, path]
        # the visitor needs the file, so it starts when the owner has written it
        good, info = talk(own, [sys.executable, "after.py", path] + RUN[b] + ["store" + EXT[b], "visit", k, path])
    return good, f"storage {a} -> {b}", info


def call(lang, *args):
    p = subprocess.run(CALL[lang] + [json.dumps(args)], cwd=HERE, capture_output=True, timeout=50)
    if p.returncode:
        raise RuntimeError(p.stderr.decode())
    return json.loads(p.stdout)


def data(pair):
    a, b = pair
    k, bad = osf.new_key(), []
    try:
        if call(b, "decrypt", k, call(a, "encrypt", k, "안녕 🌍", "행 1"), "행 1") != "안녕 🌍":
            bad.append("encrypt")
        if call(b, "verify", k, "x", call(a, "sign", k, "x")) is not True:
            bad.append("sign")
        if call(b, "unlock", call(a, "lock", k, "비번"), "비번") != k:
            bad.append("lock")
        # login client in language a against the Python server
        srv = osf.LoginServer(osf.new_key(), site="https://example.com")
        srv.enroll("이순신", k)
        if a != "python":
            n = "ab" * 32
            ans = call(a, "answer", "이순신", k, n, srv.challenge("이순신", n))
            if srv.login(ans) is None:
                bad.append("login client")
    except Exception as e:
        bad.append(str(e))
    return not bad, f"data {a} -> {b}", str(bad)


jobs = [(link, p) for p in itertools.product(LANG, LANG)] + [(data, p) for p in itertools.product(CALL, CALL)]
jobs += [(meet, p) for p in itertools.product(MEET, MEET)] + [(store, p) for p in itertools.product(('python', 'js'), repeat=2)]
with ThreadPoolExecutor(4) as ex:
    res = list(ex.map(lambda j: j[0](j[1]), jobs))
for good, name, info in res:
    print("ok  " if good else "FAIL", name, "" if good else info)
sys.exit(not all(r[0] for r in res))
