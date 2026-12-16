"""A stand-in for Samsung Jira in LENS's sign-in tests. It takes a username and password the three ways Jira Data Center
takes them from a program, and answers as Jira does:

  GET  /rest/api/2/myself             with "Authorization: Basic": 200 and the person (name, displayName, emailAddress,
                                      active); a wrong password 401 with X-Seraph-LoginReason: AUTHENTICATED_FAILED.
                                      With a session cookie instead: the session's person, or 401.
  POST /rest/auth/1/session           {"username", "password"}: 200 {"session": ...} and a JSESSIONID cookie
  POST /rest/tsv/latest/authenticate  the same, on Jira 10.2 and later (404 before)
  DELETE /rest/auth/1/session         signs the session out (204)
  GET  /rest/api/2/serverInfo         the version, to anyone

Every answer of Jira's own has an X-AREQUESTID header. The calls are kept for the tests as (method, path, what it
carried: "basic", "password" for credentials in the body, "cookie", or None) - never the password itself.

Modes, for the ways a real Jira, or what stands in front of it, can answer:
  ""            Jira 9: all of it works
  "nobasic"     Basic auth on API calls turned off (403 "Basic Authentication has been disabled on this instance.")
  "jira10"      Jira 10.2 and later: Basic off, /rest/auth/1/session refused for two-step verification, tsv works
  "secondstep"  as jira10, but tsv takes the password and wants a second step: no session
  "closed"      every way off: the login form is turned off too (SSO only)
  "captcha"     a password is not checked: 403 with AUTHENTICATION_DENIED and CAPTCHA_CHALLENGE
  "sso"         every request is sent to a sign-on page elsewhere (302), as a single sign-on filter in front would
  "page"        a 200 sign-on page, without Jira's headers
  "waf"         a 403 "Request Rejected" page, without Jira's headers (a firewall in front)
  "inactive"    the account is deactivated"""
import base64
import json
import secrets
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PASSWORD = "Lens-test-pw-1!"   # plainly not a real password (GitHub's secret scanning checks pushes)
USERS = {"alice.kim": (PASSWORD, "Alice Kim", "alice.kim@samsung.com"),
         "min.ji": ("비밀번호 ✓ \"x\":y", "Min Ji", "min.ji@samsung.com")}   # any characters, a colon too
BASIC_OFF = b'{"message":"Basic Authentication has been disabled on this instance."}'
TSV_ON = b'{"message":"The request was rejected due to two-step verification being enabled on your instance."}'


class FakeJira:
    def __init__(self, mode=""):
        self.mode, self.calls, self.sessions = mode, [], {}
        jira = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def version_string(self):
                return "BigIP" if jira.mode == "waf" else "Apache-Coyote/1.1"

            def _out(self, code, body=b"", headers=None, is_jira=True):
                self.send_response(code)
                if is_jira:
                    self.send_header("X-AREQUESTID", "1234x5678x1")
                if body[:1] in (b"{", b"[") and not any(k.lower() == "content-type" for k in (headers or {})):
                    self.send_header("Content-Type", "application/json;charset=UTF-8")
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _front(self) -> bool:
                """What stands in front of Jira answers first, in those modes."""
                if jira.mode == "waf":
                    self._out(403, b"<html><head><title>Request Rejected</title></head><body>The requested URL was "
                                   b"rejected. Please consult with your administrator.</body></html>",
                              {"Content-Type": "text/html"}, is_jira=False)
                elif jira.mode == "sso":
                    self._out(302, b"", {"Location": "https://sso.example.test/idp/login?app=jira"}, is_jira=False)
                elif jira.mode == "page":
                    self._out(200, b"<html><head><title>Samsung SSO</title></head><body>Sign in with your company "
                                   b"account</body></html>", {"Content-Type": "text/html"}, is_jira=False)
                else:
                    return False
                return True

            def _session(self):
                for part in (self.headers.get("Cookie") or "").split(";"):
                    k, _, v = part.strip().partition("=")
                    if k == "JSESSIONID" and v in jira.sessions:
                        return v
                return None

            def _password(self, user, password):
                """Jira's answer to a username and password: None for a good one (then the caller goes on), or the
                answer sent for a wrong one or a CAPTCHA."""
                if jira.mode == "captcha":
                    self._out(403, b'{"errorMessages":["Login denied"]}', {
                        "X-Seraph-LoginReason": "AUTHENTICATION_DENIED",
                        "X-Authentication-Denied-Reason": f"CAPTCHA_CHALLENGE; login-url={jira.url}/login.jsp"})
                    return True
                if USERS.get(user, (None,))[0] != password:
                    self._out(401, b'{"errorMessages":["Login failed"],"errors":{}}',
                              {"X-Seraph-LoginReason": "AUTHENTICATED_FAILED", "X-AUSERNAME": "anonymous"})
                    return True
                return None

            def _new_session(self, user, body):
                sid = secrets.token_hex(8)
                jira.sessions[sid] = user
                self._out(200, body, {"Set-Cookie": f"JSESSIONID={sid}; Path=/; HttpOnly", "X-AUSERNAME": user,
                                      "X-Seraph-LoginReason": "OK"})

            def do_GET(self):
                path = urllib.parse.urlparse(self.path).path
                auth = self.headers.get("Authorization") or ""
                sid = self._session()
                jira.calls.append(("GET", path, "basic" if auth.startswith("Basic ") else "cookie" if sid else None))
                if self._front():
                    return
                if path == "/rest/api/2/serverInfo":
                    return self._out(200, json.dumps({"version": "9.12.3", "deploymentType": "Server",
                                                      "serverTitle": "Fake Jira"}).encode())
                if path != "/rest/api/2/myself":
                    return self._out(404, b'{"errorMessages":["Not found"]}')
                user = None
                if auth.startswith("Basic "):
                    if jira.mode in ("nobasic", "jira10", "secondstep", "closed"):
                        return self._out(403, BASIC_OFF)
                    raw = base64.b64decode(auth[6:]).decode("utf-8")
                    user, _, password = raw.partition(":")
                    if self._password(user, password):
                        return
                    sid = secrets.token_hex(8)   # Jira keeps a session for a Basic request too
                    jira.sessions[sid] = user
                elif sid:
                    user = jira.sessions[sid]
                if not user:
                    return self._out(401, b'{"errorMessages":["You are not authenticated. Authentication required to '
                                          b'perform this operation."],"errors":{}}')
                _, name, email = USERS[user]
                return self._out(200, json.dumps({"name": user, "key": "JIRAUSER10101", "displayName": name,
                                                  "emailAddress": email, "active": jira.mode != "inactive"}).encode(),
                                 {"X-AUSERNAME": user, "Set-Cookie": f"JSESSIONID={sid}; Path=/; HttpOnly"})

            def do_POST(self):
                path = urllib.parse.urlparse(self.path).path
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                jira.calls.append(("POST", path, "password" if b"password" in raw else None))
                if self._front():
                    return
                if self.headers.get("X-Atlassian-Token") != "no-check":   # Jira's form-token check
                    return self._out(403, b"XSRF check failed", {"Content-Type": "text/plain"})
                if path == "/rest/auth/1/session":
                    if jira.mode in ("jira10", "secondstep", "closed"):
                        return self._out(403, TSV_ON)
                elif path == "/rest/tsv/latest/authenticate":
                    if jira.mode not in ("jira10", "secondstep", "closed"):
                        return self._out(404, b'{"errorMessages":["Not found"]}')
                    if jira.mode == "closed":
                        return self._out(403, b'{"message":"The login form is disabled."}')
                else:
                    return self._out(404, b'{"errorMessages":["Not found"]}')
                j = json.loads(raw.decode("utf-8"))
                if self._password(j.get("username"), j.get("password")):
                    return
                if jira.mode == "secondstep":
                    return self._out(200, b'{"result":"TOTP_REQUIRED"}')
                return self._new_session(j["username"], b'{"session":{"name":"JSESSIONID","value":"x"},"loginInfo":{}}')

            def do_DELETE(self):
                path = urllib.parse.urlparse(self.path).path
                sid = self._session()
                jira.calls.append(("DELETE", path, "cookie" if sid else None))
                if path == "/rest/auth/1/session" and sid:
                    jira.sessions.pop(sid, None)
                    return self._out(204)
                return self._out(401, b'{"errorMessages":["You are not authenticated."]}')

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def start(self):
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
