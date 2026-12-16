"""A stand-in for Samsung Jira in LENS's sign-in tests: login.jsp answers as Jira's does - a good username and password
get a 302 with X-Seraph-LoginReason: OK, X-AUSERNAME and a JSESSIONID cookie; a wrong one a 200 with
AUTHENTICATED_FAILED and anonymous; after `captcha_after` wrong tries, AUTHENTICATION_DENIED with
X-Authentication-Denied-Reason: CAPTCHA_CHALLENGE. /rest/api/2/myself gives the signed-in person's name, DELETE
/rest/auth/1/session signs out. Mode "silent": login.jsp answers without Jira's headers (as an SSO page in front would)."""
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {"alice.kim": ("S3cret!pw", "Alice Kim", "alice.kim@samsung.com")}


class FakeJira:
    def __init__(self, mode="", captcha_after=3):
        self.mode, self.captcha_after, self.wrong, self.calls, self.sessions = mode, captcha_after, 0, [], {}
        jira = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _out(self, code, body=b"", headers=None):
                self.send_response(code)
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _who(self):
                c = self.headers.get("Cookie") or ""
                return next((jira.sessions.get(p.split("=", 1)[1]) for p in c.split("; ") if p.startswith("JSESSIONID=")), None)

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                form = dict(urllib.parse.parse_qsl(self.rfile.read(n).decode()))
                jira.calls.append(("POST", self.path, {k: v for k, v in form.items() if k != "os_password"}))
                if self.path != "/login.jsp":
                    return self._out(404)
                if jira.mode == "silent":
                    return self._out(200, b"<html>Single sign-on</html>")
                if jira.wrong >= jira.captcha_after:
                    return self._out(200, b"<html>captcha</html>", {"X-Seraph-LoginReason": "AUTHENTICATION_DENIED",
                                                                    "X-Authentication-Denied-Reason": "CAPTCHA_CHALLENGE; login-url=/login.jsp",
                                                                    "X-AUSERNAME": "anonymous"})
                u = USERS.get(form.get("os_username"))
                if u and u[0] == form.get("os_password"):
                    sid = f"s{len(jira.sessions) + 1}"
                    jira.sessions[sid] = form["os_username"]
                    return self._out(302, b"", {"Location": "/secure/Dashboard.jspa", "Set-Cookie": f"JSESSIONID={sid}; Path=/",
                                                "X-Seraph-LoginReason": "OK", "X-AUSERNAME": form["os_username"]})
                jira.wrong += 1
                return self._out(200, b"<html>login</html>", {"X-Seraph-LoginReason": "AUTHENTICATED_FAILED", "X-AUSERNAME": "anonymous"})

            def do_GET(self):
                jira.calls.append(("GET", self.path, None))
                who = self._who()
                if self.path == "/rest/api/2/myself" and who:
                    u = USERS[who]
                    return self._out(200, json.dumps({"name": who, "displayName": u[1], "emailAddress": u[2]}).encode(),
                                     {"Content-Type": "application/json"})
                return self._out(401)

            def do_DELETE(self):
                jira.calls.append(("DELETE", self.path, None))
                c = self.headers.get("Cookie") or ""
                for p in c.split("; "):
                    if p.startswith("JSESSIONID="):
                        jira.sessions.pop(p.split("=", 1)[1], None)
                return self._out(204)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def start(self):
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
