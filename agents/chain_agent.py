"""Chain agent — pipeline state 5: compose VALIDATED findings only.

Rule-based chaining (honest composition, no exaggeration):
  redirect + XSS (same host)      -> phishing-to-execution chain
  IDOR + XSS                       -> account-takeover potential
  LFI + anything                   -> log-poisoning/RCE potential
  SSRF + anything                  -> internal/metadata exposure
  cookie-flags + XSS               -> session-theft amplification
  email pollution                  -> ATO path note
Writes chains.md; chains also feed the report's chain section.
"""
from __future__ import annotations

import os
import time
from urllib.parse import urlsplit

from agents.base import Agent

CHAIN_RULES = [
    (("open_redirect", "reflected_xss"), "redirect-to-XSS",
     "An open redirect on the same origin as a reflected XSS lets the "
     "attacker deliver the XSS through a trusted-looking link — "
     "phishing-to-execution in one step.", "high"),
    (("idor", "reflected_xss"), "idor-plus-xss",
     "Object data readable cross-account plus JavaScript execution in "
     "an authenticated origin: full account-takeover potential.", "critical"),
    (("lfi", "reflected_xss"), "lfi-to-rce-potential",
     "Local file inclusion plus stored/reflected control over content: "
     "log poisoning / session-file inclusion paths to RCE.", "critical"),
    (("ssrf", "cors_misconfiguration"), "ssrf-internal-read",
     "SSRF combined with permissive CORS can read internal endpoints "
     "cross-origin, exposing metadata and internal services.", "high"),
    (("insecure_cookie_flags", "reflected_xss"), "cookie-theft-amp",
     "XSS in an origin whose session cookie lacks HttpOnly: the script "
     "reads the session directly — cookie theft amplification.", "high"),
]
SINGLE_NOTES = [
    ("email_param_pollution", "ATO path",
     "Reset delivery to an attacker-controlled inbox is a direct "
     "account-takeover path.", "high"),
    ("ssrf", "metadata exposure",
     "Server-side requests to attacker-chosen destinations can reach "
     "cloud metadata endpoints.", "high"),
    ("lfi", "RCE potential",
     "File disclosure alone; escalate via log poisoning where writable "
     "paths exist.", "high"),
]


class ChainAgent(Agent):
    name = "chain"

    def run(self, **kwargs) -> dict:
        validated = [f for f in self.ctx.state.findings()
                     if f.status == "validated"]
        if not validated:
            self.log("no validated findings to chain")
            return self._summary(chains=0)
        by_type = {}
        for f in validated:
            by_type.setdefault(f.vuln_type, []).append(f)

        chains = []
        for (a, b), name, impact, sev in CHAIN_RULES:
            for fa in by_type.get(a, []):
                for fb in by_type.get(b, []):
                    if fa.id == fb.id:
                        continue
                    if name == "redirect-to-XSS" and \
                            urlsplit(fa.url).netloc != \
                            urlsplit(fb.url).netloc:
                        continue        # same-host requirement
                    chains.append({"name": name, "findings": (fa.id, fb.id),
                                   "types": (a, b), "impact": impact,
                                   "severity": sev})
        for ftype, name, impact, sev in SINGLE_NOTES:
            for f in by_type.get(ftype, []):
                chains.append({"name": name, "findings": (f.id,),
                               "types": (ftype,), "impact": impact,
                               "severity": sev})

        self._write_chains(chains, len(validated))
        return self._summary(chains=len(chains),
                            validated_findings=len(validated))

    def _write_chains(self, chains, n_validated):
        os.makedirs(self.ctx.reports_dir, exist_ok=True)
        path = os.path.join(self.ctx.reports_dir, "chains.md")
        lines = [
            "# Attack chains (validated findings only)",
            f"_generated {time.strftime('%Y-%m-%d %H:%M:%S')}_ "
            f"— {n_validated} validated findings considered", "",
        ]
        if not chains:
            lines.append("_no composable chains this run_")
        for c in chains:
            ids = ", ".join(f"#{i}" for i in c["findings"])
            lines.append(f"## {c['name']} ({c['severity']}) — {ids}")
            lines.append(f"- composes: {', '.join(c['types'])}")
            lines.append(f"- combined impact: {c['impact']}")
            lines.append("")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        self.log(f"chains written: {path} ({len(chains)} chains)")
