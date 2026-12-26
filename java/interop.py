"""Java with every other language: links, meetings, encryption, signatures, password-locked keys, login, files, hostile input.

python3 java/interop.py CLASS_DIRECTORY...     Uses the programs in interop/ for the other languages. Python is required;
                                               node, php and the C peer (OSF_C_PEER) are used if present.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HERE = os.path.join(ROOT, "interop")
sys.path.insert(0, os.path.join(ROOT, "python", "src"))
import osf  # noqa: E402

JAVA = ["java", "-XX:TieredStopAtLevel=1", "-XX:+UseSerialGC", "-cp", os.pathsep.join(os.path.abspath(p) for p in sys.argv[1:]),
        "org.winnerbrothers.osf.Interop"]
PEER = {"java": JAVA + ["peer"], "python": [sys.executable, "peer.py"]}
CALL = {"java": JAVA + ["call"], "python": [sys.executable, "call.py"]}
MEET = {"java": JAVA + ["meet"], "python": [sys.executable, "meet.py"]}
for name, cmd, ext in (("js", "node", "mjs"), ("php", "php", "php")):
    if shutil.which(cmd):
        PEER[name], CALL[name], MEET[name] = [cmd, "peer." + ext], [cmd, "call." + ext], [cmd, "meet." + ext]
if os.environ.get("OSF_C_PEER"):
    PEER["c"] = [os.environ["OSF_C_PEER"]]


def talk(first, second):
    """Connects the two programs with pipes; returns what they report on stderr."""
    r1, w1 = os.pipe()
    r2, w2 = os.pipe()
    pa = subprocess.Popen(first, cwd=HERE, stdin=r2, stdout=w1, stderr=subprocess.PIPE)
    pb = subprocess.Popen(second, cwd=HERE, stdin=r1, stdout=w2, stderr=subprocess.PIPE)
    [os.close(f) for f in (r1, w1, r2, w2)]
    ea, eb = pa.communicate(timeout=50)[1].decode(), pb.communicate(timeout=50)[1].decode()
    assert pa.returncode == pb.returncode == 0 and ea.startswith("ok") and eb.startswith("ok"), ea + eb
    return ea, eb


def link(a, b):
    k = osf.new_key()
    ea, eb = talk(PEER[a] + ["connect", k, "dev-1", "기지"], PEER[b] + ["accept", k, "기지", "dev-1"])
    assert "c" in (a, b) or ea == eb, "different sessions"


def meet(a, b):
    k = osf.new_key()
    ea, eb = talk(MEET[a] + ["request", k, "이순신", "정문"], MEET[b] + ["accept", k, "정문", "이순신"])
    assert ea == eb and len(ea.strip()) == 3 + 64 + 1 + 64, "different planets"


def call(lang, *args):
    p = subprocess.run(CALL[lang] + [json.dumps(args)], cwd=HERE, capture_output=True, timeout=50)
    assert p.returncode == 0, p.stderr.decode()
    return json.loads(p.stdout)


def encrypt(a, b):
    k = osf.new_key()
    assert call(b, "decrypt", k, call(a, "encrypt", k, "안녕 🌍", "행 1"), "행 1") == "안녕 🌍"


def sign(a, b):
    k = osf.new_key()
    t = call(a, "sign", k, "이순신 → 김좌진")
    assert call(b, "verify", k, "이순신 → 김좌진", t) is True and call(b, "verify", k, "김좌진 → 이순신", t) is False


def lock(a, b):
    k = osf.new_key()
    assert call(b, "unlock", call(a, "lock", k, "비번"), "비번") == k


def login(client, server):
    k, n, user = osf.new_key(), "ab" * 32, "이순신"
    if server == "python":
        srv = osf.LoginServer(osf.new_key(), site="https://example.com")
        srv.enroll(user, k)
        answer = call(client, "answer", user, k, n, srv.challenge(user, n))
        assert srv.whoami(srv.login(answer)) == user and srv.login(answer) is None
        return
    p = subprocess.Popen(JAVA + ["serve", user, k], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        def ask(m):
            p.stdin.write(json.dumps(m).encode() + b"\n")
            p.stdin.flush()
            return json.loads(p.stdout.readline())
        if client == "python":
            c = osf.LoginClient(user, k, "https://example.com")
            m = c.start()
            answer = c.answer(ask([m["user"], m["nonce"]]))
        else:
            answer = call(client, "answer", user, k, n, ask([user, n]))
        assert ask(answer) == [user] and ask(answer) == [None]
    finally:
        p.stdin.close()
        p.wait(20)


def by_meeting(client, server):
    """Login by meeting: the client in Python, the server here. A wrong key must fail."""
    k, user, site = osf.new_key(), "이순신", "https://example.com"
    for good in (True, False):
        m = osf.Meeting.request(k if good else osf.new_key(), user, site, "login", suite="X25519")
        p = subprocess.Popen(JAVA + ["login", k, user, site], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, answered = m.start(), 0
        try:
            while not m.ready:
                p.stdin.write(out.hex().encode() + b"\n")
                p.stdin.flush()
                line = p.stdout.readline()
                if not line:
                    break
                out, answered = m.step(bytes.fromhex(line.decode())), answered + 1
            if good:
                p.stdin.write(out.hex().encode() + b"\n")
                p.stdin.flush()
                assert len(m.hear(bytes.fromhex(p.stdout.readline().decode()))) == 64 and not m.alive, "no session"
            assert m.ready == good and (good or not answered), "wrong key"
        finally:
            p.kill()
            p.wait(10)


def fuzz(*_):
    """interop/fuzz.py runs one extra program given in OSF_RUST_FUZZ; here that program is Java."""
    if "js" not in PEER or "php" not in PEER:
        return "skipped: needs node and php"
    with tempfile.TemporaryDirectory() as d:
        sh = os.path.join(d, "fuzz-java")
        with open(sh, "w") as f:
            f.write("#!/bin/sh\nexec " + " ".join(f"'{x}'" for x in JAVA) + ' fuzz "$1"\n')
        os.chmod(sh, 0o755)
        p = subprocess.run([sys.executable, "fuzz.py"], cwd=HERE, capture_output=True, timeout=100, env={**os.environ, "OSF_RUST_FUZZ": sh})
    out = p.stdout.decode().strip().replace("rust", "java")
    assert p.returncode == 0, out + p.stderr.decode()
    return out


def storage(*_):
    p = subprocess.run([sys.executable, "storage.py", "java", *JAVA], cwd=HERE, capture_output=True, timeout=200)
    assert p.returncode == 0, p.stdout.decode() + p.stderr.decode()
    return p.stdout.decode().strip()


def files(*_):
    p = subprocess.run([sys.executable, "files.py", "java", *JAVA], cwd=HERE, capture_output=True, timeout=300)
    assert p.returncode == 0, p.stdout.decode() + p.stderr.decode()
    return p.stdout.decode().strip()


jobs = [(fuzz, "java", "all"), (storage, "java", "all"), (files, "java", "all")]
for x in PEER:
    jobs += [(link, *p) for p in dict.fromkeys([("java", x), (x, "java")])]
for x in MEET:
    jobs += [(meet, *p) for p in dict.fromkeys([("java", x), (x, "java")])]
for x in CALL:
    for f in (encrypt, sign, lock):
        jobs += [(f, *p) for p in dict.fromkeys([("java", x), (x, "java")])]
    jobs.append((login, x, "java"))
jobs.append((login, "java", "python"))
jobs.append((by_meeting, "python", "java"))


def run(job):
    f, a, b = job
    try:
        return True, f"{f.__name__} {a} -> {b}", f(a, b) or ""
    except Exception as e:
        return False, f"{f.__name__} {a} -> {b}", repr(e)


with ThreadPoolExecutor(4) as ex:
    res = list(ex.map(run, jobs))
for good, name, info in res:
    print("ok  " if good else "FAIL", name, info)
print(f"{len(res)} cross-language tests, {sum(not r[0] for r in res)} failed")
sys.exit(not all(r[0] for r in res))
