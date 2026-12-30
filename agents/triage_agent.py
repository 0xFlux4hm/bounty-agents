"""Triage agent — dedupe, re-verify and classify every finding.

  1. dedupe: identical (vuln_type, normalized URL, param) collapse
  2. re-verify: each finding's probe is replayed once, non-destructively;
     survivors get verified=True and a confidence bump
  3. classify: the Brain (LLM if configured, rules otherwise) assigns
     severity/confidence; unlikely findings get demoted to
     'likely-false-positive' instead of being silently dropped
"""
from __future__ import annotations

from urllib.parse import urlsplit, parse_qsl, urlencode, urlunsplit

from agents.base import Agent


def normalize_url(url):
    try:
        parts = urlsplit(url)
        pairs = sorted(parse_qsl(parts.query, keep_blank_values=True))
        return urlunsplit((parts.scheme.lower(), parts.netloc.lower(),
                           parts.path, urlencode(pairs), ""))
    except ValueError:
        return url


class TriageAgent(Agent):
    name = "triage"

    def run(self, **kwargs) -> dict:
        findings = self.ctx.state.findings()
        if not findings:
            self.log("nothing to triage")
            return self._summary(triaged=0)

        # 1) dedupe -----------------------------------------------------
        seen = {}
        removed = 0
        for f in findings:
            key = (f.vuln_type, normalize_url(f.url), f.param)
            if key in seen:
                self.ctx.state.update_finding(f.id, status="duplicate")
                removed += 1
            else:
                seen[key] = f.id
        self.log(f"dedupe: {removed} duplicates marked")

        # 2) re-verify + classify ------------------------------------
        triaged = 0
        for f in self.ctx.state.findings(status=None) or []:
            if f.status not in ("new",):
                continue
            verified = self._reverify(f)
            cls = self.ctx.brain.classify_finding({
                "vuln_type": f.vuln_type, "url": f.url, "param": f.param,
                "payload": f.payload, "evidence": f.evidence,
                "verified": verified, "detector_severity": f.severity})
            severity = cls.get("severity", f.severity)
            confidence = cls.get("confidence", f.confidence)
            status = ("validated" if (verified and
                                      confidence in ("high", "medium"))
                      else "needs-review")
            if confidence == "low" and not verified:
                status = "likely-false-positive"
            self.ctx.state.update_finding(
                f.id, severity=severity, confidence=confidence,
                status=status, verified=1 if verified else 0)
            triaged += 1
        self.log(f"classified {triaged} findings")
        return self._summary(triaged=triaged, duplicates=removed)

    def _reverify(self, f) -> bool:
        """Replay the probe once. Only cheap, deterministic checks are
        re-verified; evidence-based findings (JS secrets, OOB callbacks)
        are trusted as recorded."""
        try:
            if f.vuln_type == "open_redirect" and f.param:
                from agents.vuln_agent import MARKER_HOST
                parts = urlsplit(f.url)
                pairs = [(k, v) for k, v in
                         parse_qsl(parts.query, keep_blank_values=True)]
                out = [(k, v) if k != f.param else (k, f.payload)
                       for k, v in pairs]
                probe = urlunsplit((parts.scheme, parts.netloc, parts.path,
                                    urlencode(out), parts.fragment))
                resp = self.ctx.client.get(probe, allow_redirects=False,
                                          label="reverify")
                if resp is None or MARKER_HOST not in \
                        resp.headers.get("Location", ""):
                    return False
                # challenger control: with the payload swapped for an inert
                # value the marker must VANISH — if the site redirects to
                # the marker host regardless of our input, the finding
                # was coincidental, not caused by the parameter
                control_pairs = [(k, v) if k != f.param else (k, "bhctl")
                                 for k, v in pairs]
                control = urlunsplit((parts.scheme, parts.netloc, parts.path,
                                      urlencode(control_pairs),
                                      parts.fragment))
                cresp = self.ctx.client.get(control, allow_redirects=False,
                                            label="reverify-control")
                if cresp is not None and MARKER_HOST in \
                        cresp.headers.get("Location", ""):
                    return False     # falsified: marker present w/o payload
                return True
            if f.vuln_type == "cors_misconfiguration":
                resp = self.ctx.client.get(f.url,
                                           headers={"Origin": f.payload},
                                           label="reverify")
                if resp is not None and resp.headers.get(
                        "Access-Control-Allow-Origin") == f.payload:
                    return True
                return False
            if f.vuln_type == "403_bypass":
                resp = self.ctx.client.get(f.url, label="reverify")
                if resp is not None and 200 <= resp.status_code < 300:
                    return True
                return False
            if f.vuln_type == "lfi" and f.param:
                parts = urlsplit(f.url)
                pairs = [(k, v) for k, v in
                         parse_qsl(parts.query, keep_blank_values=True)]
                out = [(k, f.payload) if k == f.param else (k, v)
                       for k, v in pairs]
                probe = urlunsplit((parts.scheme, parts.netloc, parts.path,
                                    urlencode(out), parts.fragment))
                from agents.vuln_agent import LFI_MARKERS
                resp = self.ctx.client.get(probe, label="reverify-lfi")
                if resp is not None and \
                        any(m in (resp.text or "") for m in LFI_MARKERS):
                    return True
                return False
            if f.vuln_type in ("reflected_xss", "stored_xss"):
                # replay the canary probe: reflection must still be present
                from agents.vuln_agent import XSS_CANARY
                probe = self._inject_first_param(f.url)
                if probe is None:
                    return False
                resp = self.ctx.client.get(probe, label="reverify-xss")
                if resp is None:
                    return False
                body = resp.text or ""
                return XSS_CANARY in body or "<mark>xss</mark>" in body
        except Exception:  # noqa: BLE001
            return False
        # trusted-evidence classes: the recorded evidence IS the proof
        # (leaked markers, OOB callbacks, SQL errors, takeover signatures,
        # cookie headers). Replaying time-based/interactive probes would
        # double the load for no new information.
        if f.vuln_type in ("info_disclosure", "ssrf", "idor",
                           "sql_injection", "subdomain_takeover",
                           "insecure_cookie_flags", "email_enumeration",
                           "race_condition", "email_param_pollution",
                           "email_variation_registration"):
            return bool(f.evidence)
        return False

    def _inject_first_param(self, url):
        """Replace the first query param's value with the XSS canary."""
        from agents.vuln_agent import XSS_CANARY
        from urllib.parse import urlsplit
        pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
        if not pairs:
            return None
        out = [(k, XSS_CANARY) if i == 0 else (k, v)
               for i, (k, v) in enumerate(pairs)]
        return urlunsplit((urlsplit(url).scheme, urlsplit(url).netloc,
                           urlsplit(url).path, urlencode(out), ""))
