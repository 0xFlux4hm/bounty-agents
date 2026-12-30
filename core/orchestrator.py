"""Orchestrator — the autonomous hunt loop.

Executes the phase pipeline (recon -> discovery -> auth -> waf -> vuln ->
triage -> report). Phases are deterministic and fault-isolated: one agent
failing never stops the run. After the pipeline the Brain gets a chance
to request ONE additional pass (e.g. re-run discovery when recon found
nothing, or re-run vuln after new URLs appeared).
"""
from __future__ import annotations

import os
import time

PHASES = ["recon", "discovery", "auth", "waf", "vuln", "idor", "flows",
          "triage", "report"]


def build_context(config, dry_run=False, offline=False):
    """Assemble every shared object once and return an AgentContext."""
    from agents.base import AgentContext
    from core.brain import Brain
    from core.config import workspace_dir
    from core.guardrails import Guard
    from core.scope import ScopeGuard
    from core.state import State
    from integrations.oob import build_oob
    from tools.http import SmartClient
    from tools.runner import ToolRunner

    ws = workspace_dir(config)
    os.makedirs(ws, exist_ok=True)

    scope = ScopeGuard(config.scope_in, config.scope_out,
                       config.allowed_schemes)
    guard = Guard(config.policy, dry_run=dry_run)
    state = State(os.path.join(ws, "state.db"))
    brain = Brain(None if offline else config.llm, dry_run=dry_run)
    runner = ToolRunner(dry_run=dry_run, tool_paths=config.tools,
                        loot_dir=os.path.join(ws, "loot"), scope=scope)
    client = SmartClient(config.http, guard, scope, dry_run=dry_run,
                        proxies=config.proxies)
    oob = build_oob(config.oob)
    return AgentContext(config, state, guard, scope, brain, client, runner,
                        ws, oob=oob)


def agent_for(phase: str, ctx):
    from agents.auth_agent import AuthAgent
    from agents.discovery_agent import DiscoveryAgent
    from agents.idor_agent import IdorAgent
    from agents.flows_agent import FlowsAgent
    from agents.recon_agent import ReconAgent
    from agents.report_agent import ReportAgent
    from agents.triage_agent import TriageAgent
    from agents.vuln_agent import VulnAgent
    from agents.waf_agent import WafAgent
    return {
        "recon": ReconAgent, "discovery": DiscoveryAgent,
        "auth": AuthAgent, "waf": WafAgent, "vuln": VulnAgent,
        "idor": IdorAgent, "flows": FlowsAgent,
        "triage": TriageAgent, "report": ReportAgent,
    }[phase](ctx)


class Orchestrator:
    def __init__(self, ctx, phases=None, allow_extra_pass=True):
        self.ctx = ctx
        self.phases = phases or PHASES
        self.results = {}
        self.allow_extra_pass = allow_extra_pass

    def _summary_for_brain(self):
        s = self.ctx.state.summary()
        s["scan_done"] = "vuln" in self.results
        s["triage_done"] = "triage" in self.results
        return s

    def run(self) -> dict:
        print(f"\n=== bounty-agents :: target "
              f"{self.ctx.config.target_name} "
              f"({'DRY-RUN' if self.ctx.config.dry_run else 'LIVE'}) ===\n")
        started = time.time()

        for phase in self.phases:
            print(f"--- phase: {phase} "
                  f"({time.strftime('%H:%M:%S')}) " + "-" * 40)
            try:
                agent = agent_for(phase, self.ctx)
                self.results[phase] = agent.run()
            except Exception as exc:  # noqa: BLE001 — phase isolation
                self.results[phase] = {"agent": phase, "ok": False,
                                       "reason": f"{type(exc).__name__}: {exc}"}
                print(f"    [orchestrator] phase '{phase}' failed: {exc}")
                self.ctx.state.add_event("phase-failure",
                                         f"{phase}: {exc}")

        # one adaptive extra pass, at the brain's discretion
        if self.allow_extra_pass and self.results.get("vuln", {}).get("ok"):
            nxt = self.ctx.brain.next_action(self._summary_for_brain())
            if nxt and nxt not in self.phases:
                print(f"--- adaptive pass: {nxt} "
                      f"({time.strftime('%H:%M:%S')}) " + "-" * 36)
                try:
                    agent = agent_for(nxt, self.ctx)
                    self.results[f"pass:{nxt}"] = agent.run()
                except Exception as exc:  # noqa: BLE001
                    print(f"    [orchestrator] extra pass failed: {exc}")

        report = self.results.get("report") or self.results.get(
            "pass:report") or {"index": None}

        duration = time.time() - started
        print(f"\n=== run finished in {duration:.0f}s :: "
              f"{self.ctx.state.finding_count()} findings, "
              f"{self.ctx.state.summary()['urls']} URLs, "
              f"{self.ctx.guard.request_count} requests ===")
        if report.get("index"):
            print(f"report index: {report['index']}")
        self.ctx.state.close()
        return self.results
