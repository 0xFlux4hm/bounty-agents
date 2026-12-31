#!/usr/bin/env python3
"""Self-test: a local mock vulnerable target + a full live pipeline run.

Starts a tiny HTTP server on 127.0.0.1:8999 with intentionally vulnerable
endpoints, points the pipeline at it (scope = loopback), and asserts that
each class of finding lands in the state DB:

  * /redirect?next=      -> 302 Location reflection   (open redirect)
  * /cors                -> ACAO reflects any origin  (CORS misconfig)
  * /blocked -> 403, /blocked.json -> 200            (403 bypass)
  * /search?q=           -> param reflected unencoded (XSS reflection)
  * /api/user/{id}       -> no object authz           (IDOR)
  * /products?cat=       -> SQL error                 (SQLi)
  * /file?path=          -> traversal reads /etc/passwd (LFI)
  * /forgot              -> duplicate/array email      (email pollution)
  * /like                -> unlocked counter           (race condition)
  * / Set-Cookie sessionid -> no HttpOnly/Secure/SameSite (cookie flags)
  * /login               -> SQL error on payload      (login SQLi)

Sessions for the IDOR pair (attacker/victim, both fake accounts on the
mock) are seeded directly into the state DB — the same shape the auth
agent produces via Playwright on real targets.

Run:  python3 tests/selftest.py
"""
from __future__ import annotations

import json
import os
import posixpath
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core.config import Config, HttpConfig, PolicyConfig            # noqa
from core.orchestrator import build_context, Orchestrator           # noqa
from core.state import State                                        # noqa

HOST, PORT = "127.0.0.1", 8999
LIKE_COUNT = 0

APP_JS = """//# sourceMappingURL=app.js.map
window.__NUXT__ = true;
const endpoints = ["/api/admin/export", "/api/v1/users/me", "/api/graphql"];
const sock = new WebSocket("wss://realtime.example.internal/socket");
const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";
localStorage.setItem("access_token", "eyjwt.example.sig");
document.getElementById("out").innerHTML = location.hash.substr(1);
window.parent.postMessage({cmd: "run"}, "*");
window.addEventListener("message", function(e) { eval(e.data.script); });
function merge(a, b) { for (var k in b) { a[k] = b[k]; } return a; }
fetch("/api/graphql", {method: "POST",
  body: "query GetUser { user(id: 1) { email } }"});
"""

APP_JS_MAP = json.dumps({
    "version": 3,
    "sources": ["app.orig.js"],
    "sourcesContent": [
        "const STAGING = \"https://staging-api.example.internal/v2\";\n"
        "const mapboxToken = \"pk.eyJ1IjoiYm91bnR5YWdlbnRzIn0\";\n"
        "const role = \"admin\";"
    ]})

ATTACKER = {"email": "attacker@selftest.local", "id": 7,
            "cookie": "attacker-sess", "username": "attackeruser"}
VICTIM = {"email": "victim@selftest.local", "id": 42,
          "cookie": "victim-sess", "username": "victimuser"}
USERS = {ATTACKER["id"]: ATTACKER, VICTIM["id"]: VICTIM}


class MockTarget(BaseHTTPRequestHandler):
    def log_message(self, *a):        # silence
        pass

    def _read_json(self, silent=False):
        try:
            length = int(self.headers.get("Content-Length", 0) or 0)
            raw = self.rfile.read(length) if length else b""
            return json.loads(raw or b"{}")
        except Exception:
            if silent:
                return {}
            raise

    def _cookies(self):
        header = self.headers.get("Cookie", "") or ""
        return dict(pair.split("=", 1) for pair in header.split("; ")
                    if "=" in pair)

    def _user(self):
        """The user implied by the session cookie (None if anonymous)."""
        for u in (ATTACKER, VICTIM):
            if self._cookies().get("session") == u["cookie"]:
                return u
        return None

    def _json(self, obj, status=200, set_cookie=None):
        body = json.dumps(obj).encode()
        self.send_response(status)
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _plain(self, body: bytes, status=200):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        path = posixpath.normpath(self.path.partition("?")[0])
        payload = self._read_json(silent=True) or {}
        if path == "/login":
            cred = str(payload.get("password", "")) + \
                str(payload.get("email", ""))
            if "or '1'='1" in cred or "sleep(" in cred or \
                    "admin'--" in cred:
                self._plain(b"<html>Warning: you have an error in your "
                            b"SQL syntax</html>", status=500)
            elif "xss</mark>" in cred:
                self._plain(f"invalid credentials for {cred}".encode(),
                            status=401)
            else:
                self._plain(b"invalid credentials", status=401)
        elif path == "/forgot":
            email = payload.get("email")
            if isinstance(email, list) and len(email) > 1:
                dests = " and ".join(email)
            elif isinstance(email, str) and email:
                dests = email
            else:
                dests = None
            if dests:
                self._plain(f"reset link sent to {dests}".encode())
            else:
                self._plain(b"missing email", status=400)
        elif path == "/like":
            global LIKE_COUNT
            time.sleep(0.4)          # widen the race window
            LIKE_COUNT += 1
            self._json({"liked": True, "count": LIKE_COUNT})
        else:
            self._plain(b"not found", status=404)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        path = posixpath.normpath(path)
        pairs = dict(parse_qsl(query))

        if path == "/redirect":
            dest = pairs.get("next", "/")
            self.send_response(302)
            self.send_header("Location", dest)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/cors":
            origin = self.headers.get("Origin", "")
            body = b'{"user": "selftest"}'
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/blocked":
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/blocked.json":
            self._plain(b'{"secret": "admin"}')
        elif path == "/search":
            q = pairs.get("q", "")
            self._plain(
                f"<html><body>results for {q}</body></html>".encode())
        elif path == "/api/me":
            user = self._user()
            if user:
                self._json({"email": user["email"], "id": user["id"],
                            "username": user["username"]})
            else:
                self._json({"error": "auth required"}, status=401)
        elif path.startswith("/api/user/"):
            # THE IDOR BUG: object data returned with no authorization
            # check — whoever asks (any session, or nobody) gets it.
            try:
                uid = int(path.rsplit("/", 1)[1].split(".")[0])
            except ValueError:
                self._json({"error": "not found"}, status=404)
                return
            user = USERS.get(uid)
            if user:
                self._json({"email": user["email"], "id": user["id"],
                            "username": user["username"]})
            else:
                self._json({"error": "not found"}, status=404)
        elif path == "/products":
            cat = pairs.get("cat", "")
            if "'" in cat:      # error-based SQLi reflection
                self._plain(b"<html>Warning: you have an error in your "
                            b"SQL syntax near 'products'</html>")
            elif "sleep" in cat:    # time-based SQLi
                time.sleep(3)
                self._plain(b"<html>products list</html>")
            else:
                self._plain(b"<html>products list</html>")
        elif path == "/app.js":
            body = APP_JS.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/app.js.map":
            body = APP_JS_MAP.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/file":
            # THE LFI BUG: traversal in ?path= returns /etc/passwd
            fp = pairs.get("path", "")
            if "../" in fp or "etc/passwd" in fp:
                self._plain(b"root:x:0:0:root:/root:/bin/bash\n"
                            b"daemon:x:1:1:daemon:/usr/sbin:/bin/sh")
            else:
                self._plain(b"file not found", status=404)
        else:
            # index: session cookie with NO HttpOnly/Secure/SameSite
            links = ('<a href="/redirect?next=/home">r</a> '
                     '<a href="/search?q=phones">s</a> '
                     '<a href="/cors">c</a> <a href="/blocked">b</a> '
                     '<a href="/api/user/42">u</a> '
                     '<a href="/products?cat=1">p</a> '
                     '<a href="/file?path=static/logo.png">f</a> '
                     '<a href="/login">l</a> <a href="/like">k</a> '
                     '<a href="/app.js">js</a>')
            body = f"<html><body>{links}</body></html>".encode()
            self.send_response(200)
            self.send_header("Set-Cookie", "sessionid=abc123")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


def build_test_config():
    cfg = Config()
    cfg.target_name = "selftest"
    cfg.root_domain = HOST            # loopback as the "root"
    cfg.seed_urls = [f"http://{HOST}:{PORT}/"]
    cfg.scope_in = [f"{HOST}:{PORT}", HOST]
    cfg.policy = PolicyConfig(
        max_requests_per_host_per_minute=600, request_min_interval_ms=0)
    cfg.http = HttpConfig(timeout=10, verify_tls=False, max_crawl_depth=1,
                          max_pages_per_host=20)
    cfg.auth = {
        "login_url": f"http://{HOST}:{PORT}/login",
        "test_email": ATTACKER["email"],
        "race_test_url": f"http://{HOST}:{PORT}/like",
    }
    cfg.workspace = "/tmp/bh-selftest"
    cfg.recon.use_crtsh = False
    cfg.recon.use_passive_urls = False   # hermetic test
    cfg.dry_run = False
    return cfg


def main() -> int:
    server = ThreadingHTTPServer((HOST, PORT), MockTarget)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"[*] mock vulnerable target on http://{HOST}:{PORT}")

    import shutil
    shutil.rmtree("/tmp/bh-selftest", ignore_errors=True)

    cfg = build_test_config()
    ctx = build_context(cfg, dry_run=False, offline=True)

    # Seed the two owned sessions the auth agent would have produced
    # (Playwright isn't available in CI; shape is identical).
    ctx.state.save_session(f"{HOST}:{PORT}", ATTACKER["email"], "attacker",
                           {"cookies": {"session": ATTACKER["cookie"]}})
    ctx.state.save_session(f"{HOST}:{PORT}", VICTIM["email"], "victim",
                           {"cookies": {"session": VICTIM["cookie"]}})

    orch = Orchestrator(ctx, phases=None)      # full 8-state pipeline
    orch.run()

    ws = "/tmp/bh-selftest/selftest"
    artifacts = {
        "js-analysis.md": os.path.join(ws, "js-analysis.md"),
        "candidates.md": os.path.join(ws, "candidates.md"),
        "AUTHORIZATION.md": os.path.join(ws, "AUTHORIZATION.md"),
        "learnings.md": os.path.join(ws, "learnings.md"),
        "chains.md": os.path.join(ws, "reports", "chains.md"),
        "phase summary": os.path.join(ws, "phases", "03-find.md"),
        "learned params": os.path.join(ws, "learned", "params.txt"),
    }
    missing = [n for n, path in artifacts.items() if not os.path.isfile(path)]
    pocs = [f for f in os.listdir(os.path.join(ws, "pocs"))
            ] if os.path.isdir(os.path.join(ws, "pocs")) else []

    db = State("/tmp/bh-selftest/selftest/state.db")
    types = {f.vuln_type for f in db.findings()}

    # mechanical command-gate checks (layer: scope gate is law)
    gate_failures = []
    runner = ctx.runner
    ok, reason, _ = runner.gate_command(
        "ffuf -w words.txt -u https://evil.example.org/FUZZ -ac")
    if ok or "evil.example.org" not in reason:
        gate_failures.append("gate did not block out-of-scope host")
    ok2, _, _ = runner.gate_command(
        "ffuf -w words.txt -u http://127.0.0.1:8999/FUZZ -ac")
    if not ok2:
        gate_failures.append("gate blocked in-scope loopback host")
    ok3, _, _ = runner.gate_command(
        "sublist3r -d 127.0.0.1 -o out.txt")
    if not ok3:
        gate_failures.append("gate blocked -d loopback domain")
    print("\n=== scope gate verdicts ===")
    for label, passed in [
            ("blocks out-of-scope evil.example.org", not ok),
            ("allows in-scope loopback URL", ok2),
            ("allows -d loopback domain", ok3)]:
        print(f"  [{'PASS' if passed else 'FAIL'}] {label}")

    print("\n=== pipeline artifacts ===")
    for name, path in artifacts.items():
        print(f"  [{'PASS' if os.path.isfile(path) else 'FAIL'}] {name}")
    print(f"  [{'PASS' if pocs else 'FAIL'}] standalone PoCs "
          f"({len(pocs)} scripts in pocs/)")

    # PoC replay: the prover's standalone script must actually work
    poc_replay = "FAIL (no poc to replay)"
    for name in pocs:
        if "open_redirect" in name:
            import subprocess as _sp
            proc = _sp.run(["python3", os.path.join(ws, "pocs", name)],
                           capture_output=True, text=True, timeout=30)
            poc_replay = ("PASS" if "PoC OK" in proc.stdout
                          else f"FAIL ({proc.stdout.strip()[:60]} "
                               f"{proc.stderr.strip()[:60]})")
            break
    print(f"  [{poc_replay.split('(')[0].strip()}] PoC replay "
          f"(open redirect)")

    ep_registered = any("/api/admin/export" in u
                        for u in db.urls())
    print(f"  [{'PASS' if ep_registered else 'FAIL'}] JS endpoint "
          "(/api/admin/export) registered in map")

    print("\n=== selftest verdicts ===")
    checks = [
        ("dom_xss", "JS: DOM-XSS source/sink pair in app.js"),
        ("postMessage_insecure", "JS: postMessage wildcard + no origin check"),
        ("info_disclosure", "JS: AWS key + mapbox token via sourcemap"),
        ("open_redirect", "open redirect on /redirect?next="),
        ("cors_misconfiguration", "CORS reflection on /cors"),
        ("403_bypass", "403 bypass on /blocked.json"),
        ("reflected_xss", "XSS reflection on /search?q="),
        ("idor", "IDOR on /api/user/{id}"),
        ("sql_injection", "SQLi on /products?cat= + /login"),
        ("lfi", "LFI on /file?path="),
        ("email_param_pollution", "email pollution on /forgot"),
        ("race_condition", "race condition on /like"),
        ("insecure_cookie_flags", "cookie flags on / (sessionid)"),
    ]
    failed = [name for name, _ in checks if name not in types]
    for name, label in checks:
        status = "PASS" if name in types else "FAIL"
        print(f"  [{status}] {label}")
    print(f"\nfindings recorded: {db.finding_count()}")

    server.shutdown()
    artifact_failures = missing + ([] if pocs else ["no PoCs"])
    if "PASS" not in poc_replay.split("(")[0]:
        artifact_failures.append("poc replay failed")
    if failed or gate_failures or artifact_failures:
        print(f"FAILED: detection={failed} gate={gate_failures} "
              f"artifacts={artifact_failures}")
        return 1
    print("ALL DETECTION CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
