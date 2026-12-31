"""Orchestrator — the pipeline state machine (BugBunny principle).

  Connect -> Map -> Find -> Prove -> Chain -> Fix -> Report -> Learn

  * orchestrates, never executes against the target itself
  * non-negotiables are loaded before any other instruction (connect)
  * doctrine (skills/bb-scope first) is loaded per phase and injected
    into the agent context and the LLM brain prompts
  * every phase: bounded step budget, fault isolation, and a
    ≤300-word summary written to phases/<n>-<name>.md — workers report
    in files, not chat
  * one adaptive extra pass at the brain's discretion
  * old phase names still work (aliases) for scripts/muscle memory
"""
from __future__ import annotations

import json
import os
import time

PIPELINE = ["connect", "map", "find", "prove", "chain", "fix", "report",
            "learn"]

# old name -> pipeline phase (workers stay addressable)
ALIASES = {
    "recon": "map", "discovery": "map", "auth": "connect", "waf": "find",
    "vuln": "find", "idor": "find", "flows": "find", "triage": "prove",
}

SUMMARY_WORD_CAP = 300


def build_context(config, dry_run=False, offline=False):
    """Assemble every shared object once and return an AgentContext."""
    from agents.base import AgentContext
    from core.brain import Brain
    from core.config import workspace_dir
    from core.guardrails import Guard
    from core.nonnegotiables import NON_NEGOTIABLES_TEXT
    from core.scope import ScopeGuard
    from core.skills import load_doctrine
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
    brain.non_negotiables = NON_NEGOTIABLES_TEXT       # prefix of prompts
    runner = ToolRunner(dry_run=dry_run, tool_paths=config.tools,
                        loot_dir=os.path.join(ws, "loot"), scope=scope)
    import tools.commands as _cmds
    _cmds.EXTRA_HEADERS = list(
        (config.http.extra_headers or {}).items())
    client = SmartClient(config.http, guard, scope, dry_run=dry_run,
                        proxies=config.proxies)
    oob = build_oob(config.oob)
    ctx = AgentContext(config, state, guard, scope, brain, client, runner,
                       ws, oob=oob)
    ctx.doctrine = ""          # filled per phase below
    ctx.load_doctrine = load_doctrine
    return ctx


def agent_for(phase: str, ctx):
    from agents.base import Agent
    from agents.chain_agent import ChainAgent
    from agents.connect_agent import ConnectAgent
    from agents.find_agent import FindAgent
    from agents.fix_agent import FixAgent
    from agents.learn_agent import LearnAgent
    from agents.map_agent import MapAgent
    from agents.prove_agent import ProveAgent
    from agents.report_agent import ReportAgent
    from agents.triage_agent import TriageAgent
    mapping = {
        "connect": ConnectAgent, "map": MapAgent, "find": FindAgent,
        "prove": ProveAgent, "chain": ChainAgent, "fix": FixAgent,
        "report": ReportAgent, "learn": LearnAgent,
        # direct worker access (aliases/deep-dive runs)
        "triage": TriageAgent,
    }
    cls = mapping.get(phase)
    if cls is None:
        raise KeyError(f"unknown phase {phase!r}")
    return cls(ctx)


def _cap_words(text: str, cap: int = SUMMARY_WORD_CAP) -> str:
    words = text.split()
    return " ".join(words[:cap]) + \
        (" …[truncated]" if len(words) > cap else "")


class Orchestrator:
    def __init__(self, ctx, phases=None, allow_extra_pass=True):
        self.ctx = ctx
        self.phases = phases or PIPELINE
        self.results = {}
        self.allow_extra_pass = allow_extra_pass

    def _summary_for_brain(self):
        s = self.ctx.state.summary()
        s["scan_done"] = "find" in self.results
        s["triage_done"] = "prove" in self.results
        return s

    def _write_phase_summary(self, phase, result):
        """Workers report in files (≤300 words of pointers), not chat."""
        idx = self.phases.index(phase) + 1 \
            if phase in self.phases else 0
        path = os.path.join(self.ctx.workspace, "phases",
                            f"{idx:02d}-{phase}.md")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        body = _cap_words(json.dumps(result, indent=1, default=str))
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(f"# phase {phase}\n\n```\n{body}\n```\n")
        return path

    def run(self) -> dict:
        print(f"\n=== bounty-agents pipeline :: target "
              f"{self.ctx.config.target_name} "
              f"({'DRY-RUN' if self.ctx.config.dry_run else 'LIVE'}) ===")
        print(f"pipeline: {' -> '.join(self.phases)}\n")
        started = time.time()

        for phase in self.phases:
            print(f"--- phase: {phase} "
                  f"({time.strftime('%H:%M:%S')}) " + "-" * 40)
            # doctrine loads BEFORE the phase runs; bb-scope always first
            self.ctx.doctrine = self.ctx.load_doctrine(phase)
            if self.ctx.doctrine and not self.ctx.config.dry_run:
                first = self.ctx.doctrine.split("\n", 1)[0]
                print(f"    doctrine: {first} "
                      f"(+{len(self.ctx.doctrine.splitlines())} lines)")
            self.ctx.guard.begin_phase(phase)
            try:
                agent = agent_for(phase, self.ctx)
                self.results[phase] = agent.run()
                self.results[phase]["summary_file"] = \
                    self._write_phase_summary(phase, self.results[phase])
            except Exception as exc:  # noqa: BLE001 — phase isolation
                self.results[phase] = {"agent": phase, "ok": False,
                                       "reason": f"{type(exc).__name__}: "
                                                 f"{exc}"}
                print(f"    [orchestrator] phase '{phase}' failed: {exc}")
                self.ctx.state.add_event("phase-failure",
                                         f"{phase}: {exc}")

        # one adaptive extra pass, at the brain's discretion
        if self.allow_extra_pass and self.results.get("find", {}).get("ok"):
            nxt = self.ctx.brain.next_action(self._summary_for_brain())
            if nxt and nxt not in self.phases:
                print(f"--- adaptive pass: {nxt} "
                      f"({time.strftime('%H:%M:%S')}) " + "-" * 36)
                self.ctx.guard.begin_phase(f"pass:{nxt}")
                try:
                    agent = agent_for(nxt, self.ctx)
                    self.results[f"pass:{nxt}"] = agent.run()
                except Exception as exc:  # noqa: BLE001
                    print(f"    [orchestrator] extra pass failed: {exc}")

        report = self.results.get("report") or {"index": None}
        duration = time.time() - started
        s = self.ctx.state.summary()
        print(f"\n=== pipeline finished in {duration:.0f}s :: "
              f"{s['findings']} findings, {s['urls']} URLs, "
              f"{self.ctx.guard.request_count} requests ===")
        if report.get("index"):
            print(f"report index: {report['index']}")
        self.ctx.state.close()
        return self.results
