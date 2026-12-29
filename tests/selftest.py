#!/usr/bin/env python3
"""Self-test: a local mock vulnerable target + a full live pipeline run.

Starts a tiny HTTP server on 127.0.0.1:8999 with intentionally vulnerable
endpoints, points the pipeline at it (scope = loopback), and asserts that
each class of finding lands in the state DB:

  * /redirect?next=          -> 302 Location reflection     (open redirect)
  * /cors                    -> ACAO reflects any origin    (CORS misconfig)
  * /blocked -> 403, /blocked.json -> 200                  (403 bypass)
  * /search?q=               -> param reflected unencoded   (XSS reflection)
  * /api/user/{id}           -> no object authz             (IDOR)
  * /products?cat=           -> SQL error + sleep           (SQLi)
  * / Set-Cookie: sessionid  -> no HttpOnly/Secure/SameSite (cookie flags)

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

ATTACKER = {"email": "attacker@selftest.local", "id": 7,
            "cookie": "attacker-sess", "username": "attackeruser"}
VICTIM = {"email": "victim@selftest.local", "id": 42,
          "cookie": "victim-sess", "username": "victimuser"}
USERS = {ATTACKER["id"]: ATTACKER, VICTIM["id"]: VICTIM}


class MockTarget(BaseHTTPRequestHandler):
    def log_message(self, *a):        # silence
        pass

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
            body = b'{"secret": "admin"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/search":
            q = pairs.get("q", "")
            body = f"<html><body>results for {q}</body></html>".encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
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
                body = b"<html>Warning: you have an error in your SQL " \
                      b"syntax near 'products'</html>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif "sleep" in cat:    # time-based SQLi
                time.sleep(3)
                body = b"<html>products list</html>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                body = b"<html>products list</html>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        else:
            # index: session cookie with NO HttpOnly/Secure/SameSite
            links = ('<a href="/redirect?next=/home">r</a> '
                     '<a href="/search?q=phones">s</a> '
                     '<a href="/cors">c</a> <a href="/blocked">b</a> '
                     '<a href="/api/user/42">u</a> '
                     '<a href="/products?cat=1">p</a>')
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
    cfg.workspace = "/tmp/bh-selftest"
    cfg.recon.use_crtsh = False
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

    # recon crawls the links, vuln scans 8 classes, idor uses the two
    # seeded sessions, triage re-verifies, report drafts. Discovery's
    # heavy hidden-param probe is not needed for these vuln classes.
    orch = Orchestrator(ctx, phases=["recon", "vuln", "idor", "triage",
                                     "report"])
    orch.run()

    db = State("/tmp/bh-selftest/selftest/state.db")
    types = {f.vuln_type for f in db.findings()}

    print("\n=== selftest verdicts ===")
    checks = [
        ("open_redirect", "open redirect on /redirect?next="),
        ("cors_misconfiguration", "CORS reflection on /cors"),
        ("403_bypass", "403 bypass on /blocked.json"),
        ("reflected_xss", "XSS reflection on /search?q="),
        ("idor", "IDOR on /api/user/{id}"),
        ("sql_injection", "SQLi on /products?cat="),
        ("insecure_cookie_flags", "cookie flags on / (sessionid)"),
    ]
    failed = [name for name, _ in checks if name not in types]
    for name, label in checks:
        status = "PASS" if name in types else "FAIL"
        print(f"  [{status}] {label}")
    print(f"\nfindings recorded: {db.finding_count()}")

    server.shutdown()
    if failed:
        print(f"FAILED: {failed}")
        return 1
    print("ALL DETECTION CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
