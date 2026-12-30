"""Learn agent — pipeline state 8 (final): close the loop.

Writes:
  * learnings.md  — which technique found what, WAF behaviour, budget
  * learned/params.txt + learned/hosts.txt — discovered dictionaries
    that the NEXT run's discovery phase preloads (accumulated
    knowledge instead of starting from zero)
"""
from __future__ import annotations

import os
import time
from collections import Counter

from agents.base import Agent

TECHNIQUE_OF = {
    "open_redirect": "redirect-param probing",
    "cors_misconfiguration": "CORS origin variants",
    "403_bypass": "path/verb variants on blocked URLs",
    "reflected_xss": "canary reflection + login canary",
    "idor": "differential object probing (owned sessions)",
    "sql_injection": "error markers + bounded time-based",
    "lfi": "traversal payloads on file/path params",
    "email_param_pollution": "reset email pollution vectors",
    "race_condition": "8-request parallel burst (own account)",
    "insecure_cookie_flags": "Set-Cookie flag audit",
    "email_enumeration": "reset response differential",
    "info_disclosure": "JS secret-pattern mining",
    "subdomain_takeover": "CNAME signature matching",
    "cache_deception": "suffix probes on authed endpoints",
    "host_header_injection": "Host/X-Forwarded-Host variants",
    "ssrf": "OOB-labelled probes",
}


class LearnAgent(Agent):
    name = "learn"

    def run(self, **kwargs) -> dict:
        findings = self.ctx.state.findings()
        learned_dir = os.path.join(self.ctx.workspace, "learned")
        os.makedirs(learned_dir, exist_ok=True)

        by_tech = Counter()
        for f in findings:
            by_tech[TECHNIQUE_OF.get(f.vuln_type, f.vuln_type)] += 1
        validated = [f for f in findings if f.status == "validated"]
        val_tech = Counter(TECHNIQUE_OF.get(f.vuln_type, f.vuln_type)
                           for f in validated)

        lines = [
            "# Learnings",
            f"_generated {time.strftime('%Y-%m-%d %H:%M:%S')}_", "",
            "## Technique yield (candidates -> validated)", "",
        ]
        for tech, n in by_tech.most_common():
            lines.append(f"- {tech}: {n} candidates, "
                         f"{val_tech.get(tech, 0)} validated")
        waf = getattr(self.ctx.client, "blocked_hosts", lambda: {})()
        lines += ["", "## WAF / blocking behaviour", ""]
        if waf:
            for host, st in list(waf.items())[:10]:
                lines.append(f"- `{host}`: {st.get('blocked', 0)} blocks, "
                             f"backoff capped {st.get('backoff', 0)}s")
        else:
            lines.append("- no blocks encountered this run")
        denied = self.ctx.guard.denied
        lines += ["", "## Gate denials (what the pipeline refused to do)",
                  ""]
        if denied:
            for d in denied[:20]:
                lines.append(f"- `{d['action']}`: {d['reason'][:120]}")
        else:
            lines.append("- none (no gated technique requested)")
        lines += ["", "## Budget", "",
                  f"- requests issued: {self.ctx.guard.request_count}",
                  f"- URLs mapped: {len(self.ctx.state.urls())}",
                  f"- params discovered: {len(self.ctx.state.params())}",
                  ""]
        path = os.path.join(self.ctx.workspace, "learnings.md")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))

        # persisted dictionaries for the next run
        with open(os.path.join(learned_dir, "params.txt"), "w",
                  encoding="utf-8") as fh:
            fh.write("\n".join(sorted({p["name"] for p in
                                       self.ctx.state.params()})))
        with open(os.path.join(learned_dir, "hosts.txt"), "w",
                  encoding="utf-8") as fh:
            fh.write("\n".join(self.ctx.state.subdomains()))
        self.log(f"learnings: {path}; dictionaries persisted to "
                 f"learned/ for the next run")
        return self._summary(findings=len(findings),
                            validated=len(validated))
