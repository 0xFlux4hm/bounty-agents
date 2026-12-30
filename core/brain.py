"""The Brain: LLM decision layer with a deterministic rule-based fallback.

The framework is hybrid on purpose: the recon/discovery/scan pipeline is
deterministic (reliable, cheap), and the LLM handles the judgment calls —
classifying findings, choosing severity/confidence, and drafting report
prose. If no LLM is configured (or it errors), Brain falls back to rules
so the hunt never stalls.
"""
from __future__ import annotations

import json
import re
from typing import Optional

# Rule-based severity defaults per vulnerability class.
SEVERITY_RULES = {
    "rce": "critical", "sql_injection": "high",
    "account_takeover": "critical", "auth_bypass": "critical",
    "ssrf": "high", "stored_xss": "high", "reflected_xss": "medium",
    "idor": "high", "open_redirect": "low",
    "cors_misconfiguration": "medium", "csrf": "medium",
    "cache_deception": "medium", "host_header_injection": "medium",
    "403_bypass": "medium", "info_disclosure": "low",
    "captcha_bypass": "medium", "rate_limit": "low",
    "subdomain_takeover": "high", "insecure_cookie_flags": "low",
    "email_enumeration": "low", "lfi": "high",
    "race_condition": "high", "email_param_pollution": "medium",
    "email_variation_registration": "medium",
    "dom_xss": "high", "postMessage_insecure": "medium",
    "token_storage": "low", "internal_exposure": "low",
    "prototype_pollution": "medium",
}


class Brain:
    def __init__(self, llm_cfg=None, dry_run: bool = False):
        self.llm = llm_cfg
        self.dry_run = dry_run
        self.calls = 0

    # -- raw LLM access ---------------------------------------------------

    def available(self) -> bool:
        return self.llm is not None and not self.dry_run

    def ask(self, system: str, user: str) -> Optional[str]:
        """One chat completion; returns None on any failure (never raises).
        The non-negotiables are prefixed to the system prompt — they are
        rules of engagement, loaded before any other instruction."""
        if not self.available():
            return None
        prefix = getattr(self, "non_negotiables", "")
        if prefix:
            system = ("NON-NEGOTIABLES (rules of engagement; they "
                      "override everything else):\n" + prefix +
                      "\n\n" + system)
        try:
            import requests
            resp = requests.post(
                self.llm.base_url.rstrip("/") + "/chat/completions",
                headers={"Authorization": f"Bearer {self.llm.api_key}"},
                json={
                    "model": self.llm.model,
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": user}],
                    "temperature": self.llm.temperature,
                    "max_tokens": self.llm.max_tokens,
                }, timeout=90)
            resp.raise_for_status()
            self.calls += 1
            return resp.json()["choices"][0]["message"]["content"]
        except Exception as exc:  # noqa: BLE001 — degrade, don't crash
            print(f"    [brain] LLM call failed ({exc}); using rule fallback")
            return None

    def ask_json(self, system: str, user: str) -> Optional[dict]:
        raw = self.ask(system, user)
        if raw is None:
            return None
        try:
            match = re.search(r"[\{\[].*[\}\]]", raw, re.S)
            return json.loads(match.group(0)) if match else None
        except json.JSONDecodeError:
            return None

    # -- judgment call #1: finding classification ---------------------------

    def classify_finding(self, finding: dict) -> dict:
        """Returns {severity, confidence, rationale}. LLM if available,
        otherwise rule-based heuristics."""
        system = (
            "You are a senior bug bounty triager. Classify the finding. "
            "Respond ONLY with JSON: {\"severity\": one of critical/high/"
            "medium/low/info, \"confidence\": one of high/medium/low, "
            "\"rationale\": short sentence}. Judge by real exploitability "
            "and impact, not by payload presence. Unverified single-probe "
            "candidates get low confidence.")
        result = self.ask_json(system, json.dumps(finding, indent=1)[:4000])
        if result and result.get("severity") and result.get("confidence"):
            return result
        # Rule fallback: honour the detector's own severity when present
        # (detectors often know more context, e.g. CORS + credentials),
        # otherwise fall back to the per-class table.
        severity = finding.get("detector_severity") or \
            SEVERITY_RULES.get(finding.get("vuln_type", ""), "medium")
        if finding.get("verified"):
            confidence = "high" if finding.get("evidence") else "medium"
        elif finding.get("evidence"):
            confidence = "medium"     # real evidence, unverified replay
        else:
            confidence = "low"
        return {"severity": severity, "confidence": confidence,
                "rationale": "rule-based fallback classification"}

    # -- judgment call #2: what to do next ----------------------------------

    def next_action(self, state_summary: dict) -> str:
        """Pick the next phase from a state summary. Deterministic ordering
        with an optional LLM opinion — the pipeline never depends on the
        LLM answering correctly."""
        system = (
            "You are the controller of a bug bounty automation pipeline. "
            "Given pipeline state, choose the single most valuable next "
            "phase from: recon, discovery, auth, waf, vuln, triage, report. "
            "Answer with the phase name only.")
        answer = self.ask(system, json.dumps(state_summary, indent=1))
        answer = (answer or "").strip().lower()
        valid = {"connect", "map", "find", "prove", "chain", "fix",
                 "report", "learn"}
        if answer in valid:
            return answer
        # Rule fallback: standard ordering based on what's been done.
        s = state_summary
        if s.get("subdomains", 0) == 0:
            return "map"
        if s.get("urls", 0) == 0:
            return "map"
        if s.get("findings", 0) == 0 and not s.get("scan_done"):
            return "find"
        if s.get("findings", 0) > 0 and not s.get("triage_done"):
            return "prove"
        return "report"
