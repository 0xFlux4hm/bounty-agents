"""Fix agent — pipeline state 6: remediation guidance.

For bug bounty we do not hold the target's source: "fix" means
actionable developer guidance per validated finding and per chain,
written to remediation.md ordered by severity, referencing the PoC
so the patch can be verified against it.
"""
from __future__ import annotations

import os
import time

from agents.base import Agent
from agents.report_agent import REMEDIATION

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


class FixAgent(Agent):
    name = "fix"

    def run(self, **kwargs) -> dict:
        validated = [f for f in self.ctx.state.findings()
                     if f.status == "validated"]
        validated.sort(key=lambda f: (ORDER.get(f.severity, 4),
                                      f.vuln_type))
        pocs_dir = os.path.join(self.ctx.workspace, "pocs")

        lines = [
            "# Remediation guidance",
            f"_generated {time.strftime('%Y-%m-%d %H:%M:%S')}_", "",
            "Ordered by severity. Each item references its PoC so the",
            "patch can be verified by replaying it after the fix.", "",
        ]
        if not validated:
            lines.append("_nothing validated to remediate this run_")
        for f in validated:
            poc = os.path.join(pocs_dir,
                               f"poc-{f.id:04d}-{f.vuln_type}.py")
            lines.append(f"## [{f.severity}] {f.vuln_type} — "
                         f"finding #{f.id}")
            lines.append(f"- affected: `{f.url[:120]}`")
            if f.param:
                lines.append(f"- parameter: `{f.param}`")
            guidance = REMEDIATION.get(f.vuln_type,
                                       "Manual review required.")
            lines.append(f"- fix: {guidance}")
            lines.append(f"- verify: `python3 {os.path.basename(poc)}`"
                         " (in pocs/, expect failure/refusal after patch)")
            lines.append("")
        path = os.path.join(self.ctx.reports_dir, "remediation.md")
        os.makedirs(self.ctx.reports_dir, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        self.log(f"remediation guidance: {path} ({len(validated)} items)")
        return self._summary(items=len(validated))
