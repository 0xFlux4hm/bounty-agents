"""Scope enforcement — the hard gate every outbound request must pass.

An autonomous hunter that drifts out of scope is a liability, not a tool.
Every URL the framework touches (crawl, probe, scan) goes through
ScopeGuard.assert_url() first; violations raise ScopeViolation and are
logged as security events.
"""
from __future__ import annotations

from urllib.parse import urlsplit


class ScopeViolation(Exception):
    """Raised when a target URL is outside the authorized scope."""


# Passive intelligence providers queried ABOUT the target (never the
# target itself). Both the subprocess command gate (tools/runner.py)
# and the crt.sh client (agents/recon_agent.py) consult this fixed
# allowlist — the exception is mechanical, not an agent's judgement.
PASSIVE_PROVIDERS = {
    "crt.sh",            # certificate transparency
    "web.archive.org",    # wayback CDX — archived URL history
    "otx.alienvault.com", # OTX passive URL intel
    "urlscan.io",         # public scan archive — page URLs per domain
    # DoH verification resolvers — a local resolver's positive answer
    # is NOT proof (cloud/carrier resolvers artifact: this exact bug
    # produced 14 phantom hosts on probiller.com). DoH is the second,
    # independent vantage point (the DNS "verify method").
    "dns.google",
    "cloudflare-dns.com",
}


def _norm(host: str) -> str:
    return (host or "").strip().lower().rstrip(".")


class ScopeGuard:
    def __init__(self, in_scope: list, out_of_scope: list,
                 allowed_schemes=("http", "https")):
        self.in_scope = [_norm(d) for d in (in_scope or [])]
        self.out_of_scope = [_norm(d) for d in (out_of_scope or [])]
        self.allowed_schemes = set(allowed_schemes or ("http", "https"))

    # -- host-level checks ------------------------------------------------

    def check_host(self, host: str) -> tuple:
        """Return (in_scope, reason). A host is in scope if it equals or is
        a subdomain of an in-scope domain, and not matched by the exclusion
        list."""
        host = _norm(host)
        if not host:
            return False, "empty host"
        for bad in self.out_of_scope:
            if host == bad or host.endswith("." + bad):
                return False, f"host explicitly out of scope: {host}"
        for good in self.in_scope:
            if host == good or host.endswith("." + good):
                return True, "in scope"
        return False, f"host not in scope list: {host}"

    # -- url-level checks ---------------------------------------------------

    def check_url(self, url: str) -> tuple:
        try:
            parts = urlsplit(url)
        except ValueError as exc:
            return False, f"unparseable url: {exc}"
        if parts.scheme not in self.allowed_schemes:
            return False, f"scheme not allowed: {parts.scheme!r}"
        # Reject URLs with userinfo (e.g. https://evil@target.com) — these
        # confuse naive host matching and are a classic scope-bypass trick.
        if "@" in (parts.netloc or ""):
            return False, "userinfo in authority is not allowed"
        ok, reason = self.check_host(parts.hostname or "")
        return ok, reason

    def assert_url(self, url: str) -> None:
        ok, reason = self.check_url(url)
        if not ok:
            raise ScopeViolation(reason)

    def assert_url_or_none(self, url):
        """Validate a URL; return None and swallow the violation instead of
        raising (used when filtering large collected URL lists)."""
        if not url:
            return None
        ok, _ = self.check_url(str(url))
        return url if ok else None

    def filter_urls(self, urls):
        """Filter an iterable of URLs down to in-scope entries only."""
        out = []
        for url in urls or []:
            if not url:
                continue
            ok, _ = self.check_url(str(url))
            if ok:
                out.append(str(url))
        return out
