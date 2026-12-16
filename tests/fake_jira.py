"""A stand-in for Samsung Jira in LENS's sign-in tests: GET /rest/api/2/myself with "Authorization: Bearer <token>"
answers as Jira's does - a known personal access token gets 200 and the person (name, displayName, emailAddress,
active), anything else 401 with errorMessages. /rest/api/2/serverInfo gives the version to anyone. Every answer of
Jira's own has an X-AREQUESTID header. The calls are kept for the tests, with "bearer" for a request that carried a
token - never the token itself.

Modes, for the ways a real Jira, or what stands in front of it, can answer:
  ""          as above
  "sso"       every request is sent to a sign-on page elsewhere (302), as a single sign-on filter in front would
  "page"      a 200 sign-on page, without Jira's headers
  "waf"       a 403 "Request Rejected" page, without Jira's headers (a firewall in front)
  "disabled"  403 with errorMessages: personal access tokens turned off (the message repeats the token)
  "inactive"  the token's account is deactivated"""
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = "lens-test-token.alice.kim.0001"   # plainly not a real token (GitHub's secret scanning checks pushes)
TOKENS = {TOKEN: ("alice.kim", "Alice Kim", "alice.kim@samsung.com")}


class FakeJira:
    def __init__(self, mode=""):
        self.mode, self.calls = mode, []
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
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                path = urllib.parse.urlparse(self.path).path
                auth = self.headers.get("Authorization") or ""
                token = auth[7:] if auth.startswith("Bearer ") else ""
                jira.calls.append(("GET", path, "bearer" if token else None))
                js = {"Content-Type": "application/json;charset=UTF-8"}
                if jira.mode == "waf":
                    return self._out(403, b"<html><head><title>Request Rejected</title></head><body>The requested URL was "
                                          b"rejected. Please consult with your administrator.</body></html>",
                                     {"Content-Type": "text/html"}, is_jira=False)
                if jira.mode == "sso":
                    return self._out(302, b"", {"Location": "https://sso.example.test/idp/login?app=jira"}, is_jira=False)
                if jira.mode == "page":
                    return self._out(200, b"<html><head><title>Samsung SSO</title></head><body>Sign in with your "
                                          b"company account</body></html>", {"Content-Type": "text/html"}, is_jira=False)
                if path == "/rest/api/2/serverInfo":
                    return self._out(200, json.dumps({"version": "9.12.3", "deploymentType": "Server",
                                                      "serverTitle": "Fake Jira"}).encode(), js)
                if path != "/rest/api/2/myself":
                    return self._out(404, b'{"errorMessages":["Not found"]}', js)
                if jira.mode == "disabled":
                    return self._out(403, json.dumps({"errorMessages": [f"Personal access tokens are disabled (token {token})"],
                                                      "errors": {}}).encode(), js)
                who = TOKENS.get(token)
                if not who:
                    return self._out(401, b'{"errorMessages":["You are not authenticated. Authentication required to '
                                          b'perform this operation."],"errors":{}}', {**js, "WWW-Authenticate": "OAuth realm=\"x\""})
                return self._out(200, json.dumps({"name": who[0], "key": "JIRAUSER10101", "displayName": who[1],
                                                  "emailAddress": who[2], "active": jira.mode != "inactive"}).encode(),
                                 {**js, "X-AUSERNAME": who[0]})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def start(self):
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
