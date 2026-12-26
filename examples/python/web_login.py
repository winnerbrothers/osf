"""Working login site: python examples/python/web_login.py  ->  http://localhost:8421"""
import json
import os
import secrets
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import osf

ROOT = Path(__file__).resolve().parents[2]
FILES = {"/": ("text/html", ROOT / "examples/web/login.html"), "/osf.js": ("text/javascript", ROOT / "js/osf.js")}

PORT = int(os.environ.get("PORT", 8421))

# OSF_SITE is the address users type, e.g. https://example.com. It stops a site that relays logins to this server.
# The master key encrypts all user keys. In production set OSF_MASTER_KEY; do not keep it next to the database.
srv = osf.LoginServer(os.environ.get("OSF_MASTER_KEY") or osf.new_key(), os.environ.get("OSF_DB", ":memory:"),
                      site=os.environ.get("OSF_SITE", f"http://localhost:{PORT}"))


MEETINGS, LOCK, LIFE = {}, threading.Lock(), 30          # number -> (meeting, end); one server process keeps them


def meet(d):
    """One message of a login; a login takes four calls. Returns status, body, content type and cookie."""
    with LOCK:
        for i in [i for i, (_, end) in MEETINGS.items() if time.monotonic() > end]:
            del MEETINGS[i]
        m = MEETINGS.pop(d["id"], (None,))[0] if d.get("id") else srv.meet(d["user"])      # taken out: one call at a time
        if m is None:
            raise osf.Rejected("the planets are gone")
    out = m.step(bytes.fromhex(d["m"]))                    # raises Rejected without the user's key
    if out is not None:
        number = secrets.token_hex(16)
        with LOCK:
            MEETINGS[number] = m, time.monotonic() + LIFE
        return 200, {"id": number, "m": out.hex()}
    token = srv.session(m)
    if token is None:
        raise osf.Rejected("key replaced")
    return 200, {"m": m.finish().hex()}, "application/json", token      # both planets are gone


class Handler(BaseHTTPRequestHandler):
    def reply(self, code, body, ctype="application/json", cookie=None):
        self.send_response(code)
        self.send_header("content-type", ctype + "; charset=utf-8")
        if cookie is not None:                         # add "; Secure" when served over https
            self.send_header("set-cookie", f"sid={cookie}; HttpOnly; SameSite=Strict; Path=/")
        self.end_headers()
        self.wfile.write(body if isinstance(body, bytes) else json.dumps(body).encode())

    def do_GET(self):
        ctype, path = FILES.get(self.path, (None, None))
        self.reply(200, path.read_bytes(), ctype) if path else self.reply(404, {"error": "not found"})

    def do_POST(self):
        if self.headers.get_content_type() != "application/json":      # keeps other sites' forms out
            return self.reply(415, {"error": "json only"})
        c = SimpleCookie(self.headers.get("cookie", "")).get("sid")
        sid = c.value if c else None
        try:
            d = json.loads(self.rfile.read(min(int(self.headers.get("content-length", 0)), 10_000)))
            if self.path == "/enroll":
                self.reply(200, {"key": srv.enroll(d["user"])})
            elif self.path == "/meet":
                self.reply(*meet(d))
            elif self.path == "/me":
                self.reply(200, {"user": srv.whoami(sid)})
            elif self.path == "/logout":
                srv.logout(sid)
                self.reply(200, {}, cookie="")
            else:
                self.reply(404, {"error": "not found"})
        except osf.Rejected:
            self.reply(401, {"error": "로그인이 거부되었습니다"})
        except osf.AlreadyEnrolled:
            self.reply(409, {"error": "이미 있는 아이디입니다"})
        except (osf.OsfError, ValueError, KeyError, TypeError, AttributeError):
            self.reply(400, {"error": "bad request"})


if __name__ == "__main__":
    print(f"http://localhost:{PORT}  (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
