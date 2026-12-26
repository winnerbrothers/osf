"""Starts every example login site and logs in from Python, with attacks. python tools/test_sites.py [language ...]

A language whose tools are missing is skipped, unless it is named on the command line.
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python" / "src"))
import osf  # noqa: E402

TMP = tempfile.mkdtemp()
JAVA = sorted(str(p) for p in (ROOT / "java/src/main").rglob("*.java"))
# language: (needed programs, commands to build, command to run, its directory)
SITES = {
    "python": ([], [], [sys.executable, "examples/python/web_login.py"], "."),
    "php": (["php"], [], ["php", "-S", "localhost:{port}", "examples/php/web_login.php"], "."),
    "node": (["node"], [], ["node", "examples/node/web_login.mjs"], "."),
    "java": (["javac"], [["javac", "-encoding", "UTF-8", "-d", f"{TMP}/java", *JAVA]], ["java", "-cp", f"{TMP}/java", "examples/java/WebLogin.java"], "."),
    "go": (["go"], [["go", "build", "-o", f"{TMP}/weblogin", "./examples/weblogin"]], [f"{TMP}/weblogin"], "go"),
    "dotnet": (["dotnet"], [["dotnet", "build", "-v", "quiet", "-c", "Release", "--artifacts-path", f"{TMP}/net", "examples/dotnet/WebLogin/WebLogin.csproj"]],
               ["dotnet", f"{TMP}/net/bin/WebLogin/release/WebLogin.dll"], "."),
}


class Browser:
    def __init__(self, site, https=False):
        self.site, self.sid, self.https = site, None, https

    def post(self, path, body, ctype="application/json"):
        """Status and decoded answer. Keeps the session cookie like a browser."""
        head = {"content-type": ctype, **({"cookie": f"sid={self.sid}"} if self.sid else {})}
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        try:
            r = urllib.request.urlopen(urllib.request.Request(self.site + path, data, head), timeout=20)
        except urllib.error.HTTPError as e:
            return e.code, None
        for c in r.headers.get_all("set-cookie") or []:
            assert "httponly" in c.lower() and "samesite=strict" in c.lower(), c
            assert ("secure" in c.lower()) == self.https, c
            self.sid = "" if "max-age=0" in c.lower() else c.split(";")[0].partition("=")[2]
        return r.status, json.loads(r.read())

    def login(self, user, key, site=None, act="login"):
        """The whole login; returns the last refusal's status, or 200, and all requests."""
        m = osf.Meeting.request(key, user, site or self.site, act, suite="X25519", delta_ms=5000)
        out, number, log = m.start(), None, []
        while True:
            log.append({"user": user, **({"id": number} if number else {}), "m": out.hex()})
            code, r = self.post("/meet", log[-1])
            if code != 200:
                return code, log
            number = r.get("id")
            if m.ready:
                m.hear(bytes.fromhex(r["m"]))
                assert not m.alive
                return 200, log
            out = m.step(bytes.fromhex(r["m"]))


def check(site):
    b, user, me = Browser(site), 'O\'Neil "이순신" \\ 😀', lambda x: x.post("/me", {})[1]["user"]
    for path, text in (("/", "비밀번호 없는 로그인"), ("/osf.js", "LoginServer")):
        assert text in urllib.request.urlopen(site + path, timeout=20).read().decode(), path
    code, r = b.post("/enroll", {"user": user})
    assert code == 200 and b.post("/enroll", {"user": user})[0] == 409, "enroll"
    key = r["key"]
    assert me(b) is None
    code, log = b.login(user, key)
    assert code == 200 and me(b) == user and len(log) == 4, "login"
    thief = Browser(site)
    assert [thief.post("/meet", x)[0] for x in log[1:]] == [401] * 3, "recorded messages"
    first = thief.post("/meet", log[0])                                   # may be answered, but leads nowhere
    assert first[0] == 401 or thief.post("/meet", {**log[1], "id": first[1]["id"]})[0] == 401, "recorded login"
    for what in ({"key": osf.new_key()}, {"user": "nobody"}, {"site": "https://evil.example"}, {"act": "transfer"}):
        assert thief.login(**{"user": user, "key": key, **what})[0] == 401, what
    assert thief.sid is None and me(thief) is None
    for path, body in (("/enroll", {"user": "a|b"}), ("/enroll", {}), ("/enroll", b"{"), ("/meet", {}), ("/meet", b"[]"), ("/meet", b"\xff"), ("/meet", {"user": user, "m": "zz"}),
                       ("/meet", {"user": user, "m": "00"}), ("/meet", {"user": user, "id": "x", "m": "00"}), ("/meet", {"user": "a|b", "m": "00"}), ("/no", {})):
        assert 400 <= b.post(path, body)[0] < 500, (path, body, b.post(path, body)[0])
    assert b.post("/enroll", b"user=x", "application/x-www-form-urlencoded")[0] == 415, "form of another site"
    old = b.sid
    assert b.login(user, key)[0] == 200 and b.sid != old and me(b) == user, "second login"
    thief.sid = old
    assert me(thief) is None, "the old session is still open"
    b.post("/logout", {})
    assert not b.sid and me(b) is None, "logout"


def hostile_sizes(port, sizes):
    """A negative or too large length must not make the server read for ever, and a slow client must be cut off."""
    for size in sizes:
        with socket.create_connection(("localhost", port), 20) as c:
            c.sendall(b"POST /me HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\ncontent-length: " + size + b"\r\n\r\n" + b" " * 20_000)
            c.settimeout(20)
            try:
                got = c.recv(100)
            except ConnectionError:
                got = b""
            assert b" 200 " not in got, (size, got)


def behind_tls(site):
    """The program itself sees http, but users come through https."""
    b = Browser(site, https=True)
    key = b.post("/enroll", {"user": "김좌진"})[1]["key"]
    assert b.login("김좌진", key, "https://example.com")[0] == 200 and b.sid, "login behind a proxy"
    assert b.login("김좌진", key)[0] == 401, "another site"


failed = 0
for i, name in enumerate(sys.argv[1:] or SITES):
    need, build, run, where = SITES[name]
    if name not in sys.argv[1:] and not all(shutil.which(x) for x in need):
        print("skip", name, "(not installed)")
        continue
    port, log, p = str(18421 + i), open(f"{TMP}/{name}.log", "w+"), None
    env = {**os.environ, "PORT": port, "OSF_SITE": f"http://localhost:{port}", "OSF_DIR": f"{TMP}/php", "PYTHONPATH": str(ROOT / "python/src")}
    try:
        for c in build:
            subprocess.run(c, cwd=ROOT / where, check=True, stdout=log, stderr=log, timeout=300)
        for https in (False, True):
            if https:
                os.killpg(p.pid, signal.SIGKILL)
                p.wait(10)
                env["OSF_SITE"] = "https://example.com"
            p = subprocess.Popen([x.format(port=port) if x.startswith("localhost") else x for x in run], cwd=ROOT / where, env=env, stdout=log, stderr=log, start_new_session=True)
            for _ in range(200):
                try:
                    urllib.request.urlopen(f"http://localhost:{port}/", timeout=5).close()
                    break
                except OSError:
                    time.sleep(.1)
            if https:
                behind_tls(f"http://localhost:{port}")
            else:
                check(f"http://localhost:{port}")
                hostile_sizes(int(port), (b"-1",) if name == "php" else (b"-1", b"99999999"))     # php -S waits for all of it; a real web server has limits
        print("ok  ", name)
    except Exception as e:
        failed += 1
        log.flush()
        log.seek(0)
        print("FAIL", name, type(e).__name__, e, "\n", log.read()[-1500:])
    finally:
        if p:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait(10)
shutil.rmtree(TMP, ignore_errors=True)
sys.exit(bool(failed))
