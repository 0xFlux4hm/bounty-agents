"""SmartClient — WAF-adaptive HTTP layer used by every agent.

Every request in the framework flows through this class, which handles:

  * scope enforcement (no request leaves without passing ScopeGuard)
  * rate limiting via the shared Guard
  * User-Agent rotation
  * WAF/block detection (403/418/429/503 + known block-page markers)
  * exponential cooldown per host + proxy rotation when available
  * dry-run mode (logs the request, touches nothing)

This is the "WAF solving" half of the equation: it adapts pacing and
egress to keep the pipeline running under pressure. The other half —
technique-level bypasses — lives in vuln_agent (403 bypass variants,
verb tampering, extension tricks).
"""
from __future__ import annotations

import random
import time
from contextlib import contextmanager
from urllib.parse import urlsplit

import requests

# Fragments that indicate we've been served a block/challenge page even
# when the status code looks normal.
BLOCK_MARKERS = (
    "captcha", "cf-chl", "cloudflare", "access denied",
    "attention required", "ddos protection", "suspicious request",
    "request blocked", "waf", " Incapsula", "perimeterx", "sucuri",
)

# A plain 403 is NOT automatically a WAF block: auth-gated endpoints
# (admin panels, APIs) legitimately 403 everything, and 403s are the
# raw input for 403-bypass testing. Only rate-limit/service states and
# block-page markers count as WAF engagement.
BLOCK_STATUS = {418, 429, 503}


class SmartClient:
    def __init__(self, http_cfg, guard, scope, dry_run=False, proxies=None):
        self.cfg = http_cfg
        self.guard = guard
        self.scope = scope
        self.dry_run = dry_run
        self.proxies = list(proxies or [])
        self.proxy_idx = 0
        self.session = requests.Session()
        if self.proxies:
            self.session.proxies.update(
                self._proxy_map(self.proxies[0]))
        # host -> {"blocked": n, "cooldown_until": ts, "backoff": seconds}
        self.host_state = {}
        self.block_events = []      # (host, detail) tuples for the waf agent

    # -- internals ---------------------------------------------------------

    def _proxy_map(self, proxy):
        return {"http": proxy, "https": proxy}

    def _rotate_proxy(self):
        if len(self.proxies) > 1:
            self.proxy_idx = (self.proxy_idx + 1) % len(self.proxies)
            self.session.proxies.update(
                self._proxy_map(self.proxies[self.proxy_idx]))

    def _pick_ua(self):
        uas = self.cfg.user_agents or ["bounty-agents/1.0"]
        return random.choice(uas)

    def _cooldown(self, host, status, body=""):
        st = self.host_state.setdefault(
            host, {"blocked": 0, "cooldown_until": 0, "backoff": 15})
        st["blocked"] += 1
        st["backoff"] = min(st["backoff"] * 2, 120)     # cap 2 min (15-min caps freeze whole pipelines)
        st["cooldown_until"] = time.monotonic() + st["backoff"]
        self.block_events.append(
            (host, f"status={status} backoff={st['backoff']}s"))
        self._rotate_proxy()

    def _respect_cooldown(self, host) -> bool:
        """Circuit breaker: while a tripped host's cooldown window is
        open, requests FAIL FAST (None) instead of each sleeping up to
        60s. Without this, any per-URL probe loop on a WAF-fronted
        host pays a sleep per request and grinds for the whole run.
        Returns True when the host is probeable."""
        st = self.host_state.get(host)
        if not st:
            return True
        if time.monotonic() < st.get("cooldown_until", 0):
            return False            # breaker open — fail fast
        return True

    # -- public API ----------------------------------------------------------

    @contextmanager
    def cookie_scope(self, cookies):
        """Temporarily replace the session cookie jar with exactly `cookies`
        (or empty). Differential probes (IDOR: attacker vs victim session)
        must not inherit cookies from earlier requests — this makes each
        probe's cookie state deterministic."""
        jar = self.session.cookies
        saved = [(c.name, c.value, c.domain, c.path) for c in jar]
        jar.clear()
        try:
            for name, value in (cookies or {}).items():
                jar.set(name, value)
            yield
        finally:
            jar.clear()
            for name, value, domain, path in saved:
                jar.set(name, value, domain=domain, path=path)

    def request(self, method, url, headers=None, data=None, json=None,
                allow_redirects=False, label="", patient=False):
        """Send one guarded request. Returns a requests.Response or None
        (dry-run / transport error). Never raises for ordinary failures."""
        self.scope.assert_url(url)          # hard gate — raises if out of scope
        host = urlsplit(url).hostname or ""

        if self.dry_run:
            print(f"    [dry-run] {method} {url} label={label or '-'}")
            return None

        if not self._respect_cooldown(host):
            if patient:
                # crawls wait out the cooldown (bounded) — breadth beats
                # speed when mapping; probe loops stay fail-fast
                st = self.host_state.get(host) or {}
                wait = min(st.get("cooldown_until", 0) - time.monotonic(),
                           120)
                if wait > 0:
                    time.sleep(wait)
            else:
                return None      # circuit breaker open — fail fast
        self.guard.gate_request(host)       # pacing

        merged = {"User-Agent": self._pick_ua(),
                  "Accept": "*/*",
                  "Connection": "close"}
        # program-required headers (RoE compliance): on every request
        merged.update(getattr(self.cfg, "extra_headers", None) or {})
        if headers:
            merged.update(headers)

        try:
            resp = self.session.request(
                method, url, headers=merged, data=data, json=json,
                timeout=self.cfg.timeout,
                allow_redirects=allow_redirects,
                verify=self.cfg.verify_tls)
        except requests.RequestException as exc:
            return None

        body_head = ""
        try:
            body_head = resp.text[:2500].lower()
        except Exception:  # noqa: BLE001
            pass
        blocked = (resp.status_code in BLOCK_STATUS
                   or (resp.status_code == 403
                       and any(m in body_head for m in BLOCK_MARKERS))
                   or (resp.status_code not in (401, 403)
                       and any(m in body_head for m in BLOCK_MARKERS)))
        if blocked:
            self._cooldown(host, resp.status_code,
                           "marker" if resp.status_code not in BLOCK_STATUS
                           else "status")
        return resp

    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def post(self, url, **kw):
        return self.request("POST", url, **kw)

    # -- inspection helpers ---------------------------------------------------

    def blocked_hosts(self):
        return {h: s for h, s in self.host_state.items() if s["blocked"]}

    def location_of(self, resp) -> str:
        return (resp.headers.get("Location", "")
                if resp is not None else "")

    def body_of(self, resp, limit=2000) -> str:
        if resp is None:
            return ""
        try:
            return resp.text[:limit]
        except Exception:  # noqa: BLE001
            return ""
