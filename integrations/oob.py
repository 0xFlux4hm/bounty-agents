"""Out-of-band (OOB) endpoint integration for blind SSRF / blind XSS.

Two supported models:
  1. Poll-based (interactsh / Burp Collaborator style): probe URL is
     <label>.<oob_host>; a poll endpoint tells you which labels fired.
  2. Manual: you host a wildcard-DNS VPS, and each probe gets a unique
     label so your access log attributes the callback.

The label scheme: every SSRF/XXE/blind-XSS probe the framework injects
carries a unique short label, so a single DNS/HTTP hit in your logs
maps back to the exact parameter that triggered it.
"""
from __future__ import annotations

import re
import uuid
from typing import Optional


class OOBEndpoint:
    def __init__(self, host: str, poll_url: str = "",
                 poll_interval: int = 10, timeout_min: int = 5):
        self.host = host
        self.poll_url = poll_url.rstrip("/")
        self.poll_interval = poll_interval
        self.timeout_min = timeout_min
        self.probes = {}          # label -> (url, note)

    def new_probe(self, note=""):
        """Create a uniquely-labelled OOB URL and remember it."""
        label = uuid.uuid4().hex[:10]
        url = f"http://{label}.{self.host}"
        self.probes[label] = (url, note)
        return url

    def poll(self, label: str) -> Optional[str]:
        """Ask the poll endpoint whether `label` fired. Returns raw record
        or None. Only works with poll_url configured."""
        if not self.poll_url:
            return None
        try:
            import requests
            resp = requests.get(f"{self.poll_url}/{label}", timeout=20)
            if resp.status_code == 200 and resp.text.strip():
                return resp.text[:1000]
        except Exception:  # noqa: BLE001
            return None
        return None

    def poll_all(self):
        """Poll every registered probe; returns {label: record}."""
        fired = {}
        for label in self.probes:
            record = self.poll(label)
            if record:
                fired[label] = record
        return fired


class DisabledOOB:
    """No OOB host configured — blind testing falls back to candidates."""
    host = ""
    enabled = False

    def new_probe(self, note=""):
        return None

    def poll(self, label):
        return None

    def poll_all(self):
        return {}


def build_oob(oob_cfg: dict):
    cfg = oob_cfg or {}
    if cfg.get("enabled") and cfg.get("host"):
        return OOBEndpoint(cfg["host"], cfg.get("poll_url", ""))
    return DisabledOOB()


def extract_domain_hint(url: str) -> str:
    """Small helper: host from a URL (for display purposes)."""
    m = re.match(r"https?://([^/:?#]+)", url or "")
    return m.group(1) if m else ""
