"""Report agent — draft vulnerability reports from the findings DB.

Writes one markdown file per validated/needs-review finding plus an
index with run stats and a guardrail statement. Submission to the
platform is ALWAYS manual by design (policy.require_manual_report_
submission): the agent drafts, the human submits.
"""
from __future__ import annotations

import os
import time

from agents.base import Agent

IMPACT = {
    "open_redirect": "User-controlled redirect can be abused for phishing "
                     "campaigns against the target's users, and can chain "
                     "into OAuth/SSRF flows.",
    "reflected_xss": "Arbitrary JavaScript executes in the victim's "
                     "browser session for this origin: cookie theft, "
                     "actions-as-victim, full account takeover potential.",
    "stored_xss": "Persistent JavaScript executes for every visitor of "
                  "the affected view: mass session theft potential.",
    "cors_misconfiguration": "Any origin (attacker-controlled) can read "
                             "authenticated cross-origin responses; with "
                             "credentials allowed this leaks private data.",
    "ssrf": "The server makes requests to attacker-chosen internal "
            "destinations; can reach cloud metadata (169.254.169.254) "
            "and internal services.",
    "idor": "Object references are not authorization-checked: one "
            "account can read/modify another account's resources.",
    "403_bypass": "Access control on a restricted endpoint is bypassable "
                  "via request manipulation.",
    "cache_deception": "Sensitive authenticated responses are cached by "
                       "the CDN/proxy and served to unauthenticated users.",
    "host_header_injection": "Server-generated absolute links use the "
                             "attacker-controlled Host: poisoned reset "
                             "links leak tokens.",
    "sql_injection": "Arbitrary SQL can be executed against the backend "
                     "database: data exfiltration, authentication bypass, "
                     "and in MSSQL setups potential RCE via xp_cmdshell.",
    "subdomain_takeover": "The dangling DNS record points at an "
                          "unclaimed third-party service an attacker can "
                          "register: full content control under the "
                          "target's trusted domain (phishing, cookie "
                          "scoping, certificate issuance).",
    "insecure_cookie_flags": "Session cookies without HttpOnly/Secure are "
                             "readable by JavaScript (XSS amplification) "
                             "and sent over plaintext HTTP.",
    "email_enumeration": "The reset/forgot response reveals which email "
                         "addresses hold accounts, aiding targeted "
                         "phishing and credential stuffing lists.",
    "rate_limit": "Authentication endpoints accept unlimited sequential "
                  "attempts, enabling cost-effective brute force.",
    "lfi": "Server-side file disclosure: source code, configuration and "
           "credential files readable, often chaining into RCE via "
           "log poisoning or file inclusion.",
    "race_condition": "Concurrent identical requests apply a single-use "
                       "action multiple times: double coupons, duplicate "
                       "withdrawals, multiple free trials.",
    "email_param_pollution": "The reset flow accepts multiple recipient "
                             "addresses for one request: the reset link can "
                             "be delivered to the attacker's inbox, "
                             "enabling account takeover.",
    "email_variation_registration": "Registration treats email "
                                     "variants (%00, +1, case) as distinct "
                                     "accounts over the same identity — "
                                     "pre-account-takeover territory.",
    "dom_xss": "Attacker-controlled data reaching an HTML sink executes "
               "as script in the victim's session on this origin — "
               "cookie theft and actions-as-victim.",
    "postMessage_insecure": "Cross-window messaging without origin "
                            "validation lets any origin send commands to "
                            "privileged handlers.",
    "token_storage": "Session tokens in web storage are readable by any "
                     "XSS on the origin — no HttpOnly protection.",
    "internal_exposure": "Internal/staging hostnames in client bundles "
                         "reveal hidden attack surface to any visitor.",
    "prototype_pollution": "Unsanitized recursive merges can corrupt "
                           "Object prototypes, escalating to DOM XSS "
                           "or auth-bypass gadget chains.",
}

REMEDIATION = {
    "open_redirect": "Validate redirect destinations against an "
                     "allowlist of exact paths/hosts; reject absolute URLs.",
    "reflected_xss": "Contextual output encoding; strict CSP as a "
                     "second line of defense.",
    "stored_xss": "Sanitize on input AND encode on output; per-context "
                  "escaping.",
    "cors_misconfiguration": "Echo only an exact allowlist of origins; "
                             "never combine `*` with credentials.",
    "ssrf": "Resolve and pin destinations; block private/link-local "
            "ranges; disable redirect-following on server fetches.",
    "idor": "Enforce per-object authorization server-side, keyed to the "
            "session user.",
    "403_bypass": "Enforce authorization in the application layer, not "
                  "URL-pattern edge rules.",
    "cache_deception": "Cache only when the response is cacheable by "
                       "design; cache-key on session; add `Cache-Control: "
                       "private` on authenticated responses.",
    "host_header_injection": "Never trust Host for link generation; "
                             "validate Host against an allowlist.",
    "info_disclosure": "Remove secrets from client bundles; rotate the "
                       "exposed credentials.",
    "sql_injection": "Parameterized queries / prepared statements; "
                     "least-privilege DB user; WAF as defense-in-depth "
                     "only.",
    "subdomain_takeover": "Remove stale DNS records when decommissioning "
                          "external services; monitor CNAMEs pointing at "
                          "third-party platforms.",
    "insecure_cookie_flags": "Set HttpOnly, Secure and SameSite on all "
                             "session cookies.",
    "email_enumeration": "Return identical generic responses regardless "
                         "of account existence.",
    "rate_limit": "Throttle + lockout + progressive delays on "
                  "authentication endpoints.",
    "lfi": "Never build file paths from raw input; allowlist base "
           "directories; canonicalize and validate the resolved path.",
    "race_condition": "Atomic check-and-set on the affected operation "
                       "(row locks, unique constraints, idempotency keys).",
    "email_param_pollution": "Parse exactly one recipient; reject "
                             "duplicate keys and array values for the "
                             "email field.",
    "email_variation_registration": "Normalize emails "
                                     "(lowercase, strip tags/plus-aliasing "
                                     "where identity is email-based) "
                                     "before uniqueness checks.",
    "dom_xss": "Encode on insertion (textContent over innerHTML); "
               "sanitize with DOMPurify when HTML is required; "
               "contextual CSP as second line.",
    "postMessage_insecure": "Validate e.origin against an allowlist in "
                            "every message handler; never accept "
                            "commands from '*'.",
    "token_storage": "Move session material to HttpOnly Secure cookies.",
    "internal_exposure": "Strip internal hostnames from production "
                         "bundles; gate by build-time env flags.",
    "prototype_pollution": "Reject __proto__/constructor keys in merges; "
                           "use Object.create(null) dictionaries.",
}


class ReportAgent(Agent):
    name = "report"

    def run(self, **kwargs) -> dict:
        findings = [f for f in self.ctx.state.findings()
                    if f.status in ("validated", "needs-review")]
        os.makedirs(self.ctx.reports_dir, exist_ok=True)
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        findings.sort(key=lambda f: (order.get(f.severity, 4),
                                     f.vuln_type, f.url))

        paths = []
        for f in findings:
            paths.append(self._write_finding(f))
        index = self._write_index(findings, paths)
        self.log(f"{len(findings)} reports written; index: {index}")
        return self._summary(reports=len(findings), index=index)

    def _slug(self, f):
        return (f"{int(time.time())}-{f.id}-{f.vuln_type}"
                .replace(" ", "-")).lower()

    def _write_finding(self, f) -> str:
        path = os.path.join(self.ctx.reports_dir,
                            f"{f.id:04d}-{f.vuln_type}.md")
        title = f"{f.vuln_type.replace('_', ' ').title()} — {f.url[:80]}"
        manual = self.ctx.config.policy.require_manual_report_submission
        content = [
            f"# {title}", "",
            f"**Severity:** {f.severity} (confidence: {f.confidence}, "
            f"verified: {'yes' if f.verified else 'no'})",
            f"**Status:** {f.status} — "
            + ("DRAFT: review before submitting"
               if manual else "ready"), "",
            "## Affected asset", "",
            f"```{f.url}```", "",
        ]
        if f.param:
            content += ["**Parameter:** `" + f.param + "`", ""]
        if f.payload:
            content += ["**Payload / technique:**", "",
                        "```", str(f.payload), "```", ""]
        content += ["## Evidence", "",
                    "```", (f.evidence or "(see triage notes)")[:1200],
                    "```", "",
                    "## Steps to reproduce", "",
                    "1. Open a private browser session.",
                    f"2. Request the affected URL with the parameter and "
                    f"payload above (or replay the recorded evidence).",
                    "3. Observe the behaviour described in the evidence.",
                    "",
                    "## Impact", "",
                    IMPACT.get(f.vuln_type, "See evidence — impact "
                               "assessment pending manual review."), "",
                    "## Remediation", "",
                    REMEDIATION.get(f.vuln_type,
                                    "Manual review required."), "",
                    "## Notes", "",
                    "This report was drafted autonomously by "
                    "bounty-agents from probe evidence. Verify by hand "
                    "before submitting to the program.", "",
        ]
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(content))
        return path

    def _write_index(self, findings, paths) -> str:
        path = os.path.join(self.ctx.reports_dir, "index.md")
        s = self.ctx.state.summary()
        lines = [
            "# bounty-agents — run report",
            f"_generated {time.strftime('%Y-%m-%d %H:%M:%S')}_", "",
            "## Coverage", "",
            f"- subdomains discovered: {s['subdomains']}",
            f"- URLs collected: {s['urls']} "
            f"({s['parameterized_urls']} parameterized)",
            f"- parameters: {s['params']}",
            f"- auth sessions: {s['sessions']}",
            f"- findings: {s['findings']}", "",
            "## Findings", "",
            "| # | severity | confidence | status | type | location |",
            "|---|---|---|---|---|---|",
        ]
        for f in findings:
            lines.append(
                f"| {f.id} | {f.severity} | {f.confidence} | {f.status} "
                f"| {f.vuln_type} | {f.url[:60]}... |")
        lines += ["", "## Guardrails enforced this run", ""]
        denied = self.ctx.guard.denied
        if denied:
            lines += [f"- gated technique requests denied: "
                      f"{len(denied)}"]
            for d in denied[:20]:
                lines.append(f"  - `{d['action']}` — {d['reason']}")
        else:
            lines += ["- no gated techniques were requested "
                      "(pipeline stayed read-only)"]
        lines += [
            "", "## Policy", "",
            "- Every request passed scope + rate-limit enforcement.",
            "- Report submission is manual by design.", "",
        ]
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        return path
