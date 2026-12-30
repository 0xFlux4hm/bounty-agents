"""Find agent — pipeline state 3: the hunters, producing CANDIDATES.

Delegates in order:
  * WafAgent   — adapt first (fingerprint + pacing strategy)
  * VulnAgent  — the pure-Python scanner (12 test families)
  * IdorAgent  — object-authz tests with owned sessions
  * FlowsAgent — auth-flow attacks (login SQLi, email pollution, race)

Every finding lands in state with status 'new' (= CANDIDATE). This
phase writes candidates.md (the candidate register) — hunters never
emit verdicts; that belongs to the prover (next phase).
"""
from __future__ import annotations

import os
import time

from agents.base import Agent
from agents.flows_agent import FlowsAgent
from agents.idor_agent import IdorAgent
from agents.vuln_agent import VulnAgent
from agents.waf_agent import WafAgent


class FindAgent(Agent):
    name = "find"

    def run(self, **kwargs) -> dict:
        before = self.ctx.state.finding_count()
        out = {}
        for cls in (WafAgent, VulnAgent, IdorAgent, FlowsAgent):
            try:
                out[cls.name] = cls(self.ctx).run()
            except Exception as exc:  # noqa: BLE001 — fault isolation
                out[cls.name] = {"agent": cls.name, "ok": False,
                                 "reason": str(exc)}
                self.log(f"{cls.name} failed: {exc}")
        candidates = self.ctx.state.finding_count() - before
        self._write_candidates(before)
        return self._summary(new_candidates=candidates,
                            delegates={k: bool(v.get("ok", True))
                                       for k, v in out.items()})

    def _write_candidates(self, before_id: int):
        """The candidate register — evidence-backed suspicions only."""
        os.makedirs(self.ctx.workspace, exist_ok=True)
        path = os.path.join(self.ctx.workspace, "candidates.md")
        rows = [f for f in self.ctx.state.findings(status="new")]
        lines = [
            "# Candidate register (hunters' output)",
            f"_generated {time.strftime('%Y-%m-%d %H:%M:%S')}_", "",
            "Candidates are evidence-backed suspicions. Nothing here is a",
            "finding until the prover replays it and the challenger's",
            "negative control fails to falsify it.", "",
        ]
        if not rows:
            lines.append("_no candidates this run_")
        for f in rows:
            lines.append(f"## #{f.id} {f.vuln_type} — "
                         f"sev~{f.severity} conf~{f.confidence}")
            lines.append(f"- location: {f.url}")
            if f.param:
                lines.append(f"- parameter: `{f.param}`")
            if f.payload:
                lines.append(f"- technique: `{str(f.payload)[:120]}`")
            lines.append(f"- observation: {f.evidence[:300]}")
            lines.append("")
        lines += ["---", "",
                 "Handoffs to the prover carry locations and observations",
                 "above — never verdicts.", ""]
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        self.log(f"candidate register: {path} ({len(rows)} candidates)")
