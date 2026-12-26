"""Working login site: python examples/python/web_login.py  ->  http://localhost:8421"""
import json
import os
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
            elif self.path == "/challenge":
                self.reply(200, srv.challenge(d["user"], d["nonce"]))
            elif self.path == "/login":
                token = srv.login(d)
                self.reply(200, {"user": srv.whoami(token)}, cookie=token) if token else self.reply(401, {"error": "login refused"})
            elif self.path == "/me":
                self.reply(200, {"user": srv.whoami(sid)})
            elif self.path == "/logout":
                srv.logout(sid)
                self.reply(200, {}, cookie="")
            else:
                self.reply(404, {"error": "not found"})
        except osf.AlreadyEnrolled:
            self.reply(409, {"error": "이미 있는 아이디입니다"})
        except (osf.OsfError, ValueError, KeyError, TypeError, AttributeError):
            self.reply(400, {"error": "bad request"})


if __name__ == "__main__":
    print(f"http://localhost:{PORT}  (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
