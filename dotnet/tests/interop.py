"""The .NET library with the other languages, in both directions, over the protocols of ../../interop.

python3 dotnet/tests/interop.py <path to the built PlanetOsf.Tests program>
"""
import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

INTEROP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "interop")
sys.path.insert(0, os.path.join(INTEROP, "..", "python", "src"))
import osf.coin  # noqa: E402
from osf.meeting import Meeting  # noqa: E402

NET = [os.path.abspath(sys.argv[1])]
PEER = {"python": [sys.executable, "peer.py"], "js": ["node", "peer.mjs"], "dotnet": NET}
CALL = {"python": [sys.executable, "call.py"], "js": ["node", "call.mjs"], "dotnet": NET}
if shutil.which("php"):
    PEER["php"], CALL["php"] = ["php", "peer.php"], ["php", "call.php"]
else:
    print("skip php (not installed)")
if os.environ.get("OSF_C_PEER"):                         # built from interop/peer.c
    PEER["c"] = [os.environ["OSF_C_PEER"]]


def link(a, b):
    k = osf.new_key()
    r1, w1 = os.pipe()
    r2, w2 = os.pipe()
    pa = subprocess.Popen(PEER[a] + ["connect", k, "dev-1", "기지"], cwd=INTEROP, stdin=r2, stdout=w1, stderr=subprocess.PIPE)
    pb = subprocess.Popen(PEER[b] + ["accept", k, "기지", "dev-1"], cwd=INTEROP, stdin=r1, stdout=w2, stderr=subprocess.PIPE)
    for f in (r1, w1, r2, w2):
        os.close(f)
    ea, eb = pa.communicate(timeout=50)[1].decode(), pb.communicate(timeout=50)[1].decode()
    same = "c" in (a, b) or ea.split()[1:] == eb.split()[1:]           # the C peer does not print the session
    assert pa.returncode == pb.returncode == 0 and ea.startswith("ok") and same, ea + eb



def meeting(requester, acceptor):
    """One act between .NET and Python: request with data, one message each way, final frame from the accepting side."""
    k, who, door = osf.new_key(), "이순신", "정문"
    asks = requester == "python"
    m = Meeting.request(k, who, door, "열기", "문 3", suite="X25519") if asks else Meeting.accept(k, door, who, {"열기"}, suite="X25519")
    p = subprocess.Popen(NET + (["admit", k, door, who] if asks else ["request", k, who, door]),
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def send(b):
        p.stdin.write(b.hex().encode() + b"\n")
        p.stdin.flush()

    def get():
        return bytes.fromhex(p.stdout.readline().decode())
    try:
        if asks:
            send(m.start())
        while not m.ready:
            out = m.step(get())
            if out is not None:
                send(out)
        assert (m.act, m.data.decode()) == ("열기", "문 3"), "act"
        if asks:
            send(m.say("두 명"))
            assert m.hear(get()).decode() == "확인" and m.alive, "answer"
            assert m.hear(get()).decode() == "완료", "final frame"
        else:
            assert m.hear(get()).decode() == "두 명", "message"
            send(m.say("확인"))
            send(m.finish("완료"))
        err = p.communicate(timeout=50)[1].decode()
        assert p.returncode == 0 and err.split() == ["ok", *m.planets, "gone"] and not m.alive, err
    finally:
        p.kill()
        p.wait(10)


def run(cmd, *args):
    p = subprocess.run(cmd + [json.dumps(args)], cwd=INTEROP, capture_output=True, timeout=50)
    assert p.returncode == 0, p.stderr.decode()
    return json.loads(p.stdout)


def data(a, b):
    k, text = osf.new_key(), "안녕 🌍\n\"\\"
    assert run(CALL[b], "decrypt", k, run(CALL[a], "encrypt", k, text, "행 1"), "행 1") == text, "encrypt"
    tok = run(CALL[a], "sign", k, "값")
    assert run(CALL[b], "verify", k, "값", tok) is True and run(CALL[b], "verify", k, "갑", tok) is False, "sign"
    assert run(CALL[b], "unlock", run(CALL[a], "lock", k, "비번"), "비번") == k, "lock"


def login_client(_):
    """.NET client, Python server; the .NET client must also refuse a server without the key."""
    k, n = osf.new_key(), "ab" * 32
    srv, fake = osf.LoginServer(osf.new_key(), site="https://example.com"), osf.LoginServer(osf.new_key(), site="https://example.com")
    srv.enroll("이순신", k)
    ans = run(NET, "answer", "이순신", k, n, srv.challenge("이순신", n))
    tok = srv.login(ans)
    assert srv.whoami(tok) == "이순신" and srv.login(ans) is None, "login"
    p = subprocess.run(NET + [json.dumps(["answer", "이순신", k, n, fake.challenge("이순신", n)])], capture_output=True, timeout=50)
    assert p.returncode and b"server proof is wrong" in p.stderr, "fake server accepted"


def login_server(client):
    """.NET server; the client runs in another language."""
    k, n = osf.new_key(), "cd" * 32
    p = subprocess.Popen(NET + ['["serve"]'], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def ask(*msg):
        p.stdin.write(json.dumps(msg).encode() + b"\n")
        p.stdin.flush()
        return json.loads(p.stdout.readline())
    try:
        ask("enroll", "이순신", k)
        if client == "python":
            c = osf.LoginClient("이순신", k, "https://example.com")
            hello = c.start()
            ans = c.answer(ask("challenge", hello))
        else:
            ans = run(CALL[client], "answer", "이순신", k, n, ask("challenge", {"user": "이순신", "nonce": n}))
        assert ask("login", {**ans, "tag": "0" * 64, "id": "x"}) is None, "forged answer"
        tok = ask("login", ans)
        assert tok and ask("whoami", tok) == "이순신" and ask("login", ans) is None, "login"
    finally:
        p.stdin.close()
        p.wait(10)


def by_meeting(client, server):
    """Login by meeting: the client in Python, the server here. A wrong key must fail."""
    k, user, site = osf.new_key(), "이순신", "https://example.com"
    for good in (True, False):
        m = osf.Meeting.request(k if good else osf.new_key(), user, site, "login", suite="X25519")
        p = subprocess.Popen(NET + ["login", k, user, site], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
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


def transactions(_):
    for tx in ({"to": "김좌진", "amount": 5}, {"😀": 1, "\uffee": 2, "b": [None, True, -7, {"é": "a/b\"\\\n\x01\x7f\u2028"}]}, []):
        assert run(NET, "canonical", tx) == osf.coin.canonical_tx(tx), tx


def fuzz(_):
    """4,000 damaged inputs: interop/fuzz.py, with this library in the place it offers to a compiled program."""
    p = subprocess.run([sys.executable, "fuzz.py"], cwd=INTEROP, env={**os.environ, "OSF_RUST_FUZZ": NET[0]}, capture_output=True, timeout=100)
    out = p.stdout.decode()
    print("     fuzz (here 'rust' is .NET):", out.strip()[-1500:])
    assert p.returncode == 0, p.stderr.decode()[-1500:]


def storage(_):
    p = subprocess.run([sys.executable, "storage.py", "dotnet", *NET], cwd=INTEROP, capture_output=True, timeout=200)
    print("    ", p.stdout.decode().strip())
    assert p.returncode == 0, p.stderr.decode()


def files(_):
    p = subprocess.run([sys.executable, "files.py", "dotnet", *NET], cwd=INTEROP, capture_output=True, timeout=300)
    print("    ", p.stdout.decode().strip())
    assert p.returncode == 0, p.stderr.decode()


others = [x for x in PEER if x != "dotnet"]
jobs = [(link, p) for o in others for p in ((o, "dotnet"), ("dotnet", o))] + [(link, ("dotnet", "dotnet"))]
jobs += [(by_meeting, ("python", "dotnet")), (storage, ("all",)), (files, ("all",))]
jobs += [(meeting, p) for p in (("python", "dotnet"), ("dotnet", "python"))]
jobs += [(data, p) for o in CALL if o != "dotnet" for p in ((o, "dotnet"), ("dotnet", o))]
jobs += [(login_client, ("python server",))] + [(login_server, (c,)) for c in CALL if c != "dotnet"] + [(transactions, ("python",))]
if shutil.which("php"):                                   # fuzz.py needs it
    jobs.append((fuzz, ("all",)))


def attempt(job):
    f, a = job
    try:
        f(*a)
        return True, f"ok   {f.__name__} {' to '.join(a)}"
    except Exception as e:
        return False, f"FAIL {f.__name__} {' to '.join(a)}: {type(e).__name__} {e}"


with ThreadPoolExecutor(4) as ex:
    res = list(ex.map(attempt, jobs))
print("\n".join(r[1] for r in res))
print(f"{len(res)} interop jobs, {sum(not r[0] for r in res)} failed")
sys.exit(not all(r[0] for r in res))
