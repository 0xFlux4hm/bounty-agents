"""Guardrails: rate limiting, tiered escalation, step budgets, gates.

Principle layers 3+5: technique authorization is a LADDER.

  T0 passive   — third-party sources only
  T1 active-light (default) — bounded probes, own-account flows
  T2 intrusive — DoS-class / bombing / brute / destructive: requires
                 BOTH the program-permission flag (config policy) AND
                 operator approval for this run
                 (`--t2` / `policy.escalation_tier: 2`).

  * RateLimiter    — per-host pacing + per-minute and global budgets
  * Guard          — action gates (tier logic), per-phase step budgets
                     (a worker can never run away), denial logging.
"""
from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field


@dataclass
class ActionDecision:
    allowed: bool
    action: str
    reason: str


# Named techniques -> (policy flag that unlocks them, escalation tier).
# Anything not listed here is T1 and allowed by default.
PROHIBITED_BY_DEFAULT = {
    "dos_upload": ("allow_dos_tests", 2),
    "pixel_flood": ("allow_dos_tests", 2),
    "large_file_dos": ("allow_dos_tests", 2),
    "zip_bomb": ("allow_dos_tests", 2),
    "email_bombing": ("allow_email_bombing", 2),
    "bruteforce_others": ("allow_bruteforce_others", 2),
    "destructive": ("allow_destructive", 2),
    "file_overwrite": ("allow_destructive", 2),
    "ratelimit_probe": ("allow_ratelimit_probe", 2),
}


class RateLimiter:
    """Per-host token pacing with global budget."""

    def __init__(self, min_interval_ms: int = 400,
                 per_host_per_minute: int = 60, max_total: int = 20000):
        self.min_interval = max(0, min_interval_ms) / 1000.0
        self.per_minute = per_host_per_minute
        self.max_total = max_total
        self._last: dict = {}
        self._window: dict = {}
        self._total = 0

    def acquire(self, host: str) -> float:
        """Block until a request slot for `host` is available."""
        if self._total >= self.max_total:
            raise RuntimeError(
                f"global request budget exhausted ({self.max_total}); "
                "stopping to respect the target")
        slept = 0.0
        now = time.monotonic()

        last = self._last.get(host)
        if last is not None:
            wait = self.min_interval - (now - last)
            if wait > 0:
                time.sleep(wait)
                slept += wait
                now = time.monotonic()

        win = self._window.setdefault(host, deque())
        while win and now - win[0] > 60:
            win.popleft()
        if len(win) >= self.per_minute:
            wait = 60 - (now - win[0]) + 0.05
            time.sleep(max(wait, 0))
            slept += max(wait, 0)
            now = time.monotonic()
            while win and now - win[0] > 60:
                win.popleft()

        win.append(now)
        self._last[host] = now
        self._total += 1
        return slept


class PhaseBudgetExceeded(RuntimeError):
    """A worker exhausted its per-phase step budget."""


class Guard:
    """Central policy gate + rate limiter shared by all agents."""

    def __init__(self, policy, dry_run: bool = False):
        self.policy = policy
        self.dry_run = dry_run
        self.limiter = RateLimiter(
            min_interval_ms=policy.request_min_interval_ms,
            per_host_per_minute=policy.max_requests_per_host_per_minute,
            max_total=policy.max_total_requests)
        self.denied: list = []      # every denied action is recorded
        self.request_count = 0
        # per-phase step budgets (principle: no worker runs away)
        self.phase_name = None
        self.phase_count = 0
        self.phase_budget = getattr(policy, "phase_request_budget", 500)

    # -- phase budgets -----------------------------------------------------

    def begin_phase(self, name: str):
        self.phase_name = name
        self.phase_count = 0

    def _phase_step(self):
        self.phase_count += 1
        if self.phase_count > self.phase_budget:
            raise PhaseBudgetExceeded(
                f"phase '{self.phase_name}' exhausted its "
                f"{self.phase_budget}-request step budget")

    # -- technique gates (tier ladder) -------------------------------------

    def tier_for(self, action: str) -> int:
        entry = PROHIBITED_BY_DEFAULT.get(action)
        return entry[1] if entry else 1

    def decision_for(self, action: str) -> ActionDecision:
        entry = PROHIBITED_BY_DEFAULT.get(action)
        if entry is None:
            return ActionDecision(True, action, "T1: not a gated technique")
        flag, tier = entry
        operator_tier = getattr(self.policy, "escalation_tier", 1)
        if not bool(getattr(self.policy, flag, False)):
            reason = (f"action '{action}' is T{tier} and the program-"
                      f"permission flag '{flag}' is false — most programs "
                      "prohibit this class of test")
            self.denied.append({"action": action, "reason": reason,
                                "ts": time.strftime("%Y-%m-%d %H:%M:%S")})
            return ActionDecision(False, action, reason)
        if tier == 2 and operator_tier < 2:
            reason = (f"action '{action}' is T2: program permission exists "
                      f"('{flag}') but operator approval for this run is "
                      f"missing (escalation_tier={operator_tier}; approve "
                      "with --t2 / policy.escalation_tier: 2)")
            self.denied.append({"action": action, "reason": reason,
                                "ts": time.strftime("%Y-%m-%d %H:%M:%S")})
            return ActionDecision(False, action, reason)
        return ActionDecision(
            True, action,
            f"T{tier}: program permission + operator approval present")

    def action_allowed(self, action: str) -> bool:
        return self.decision_for(action).allowed

    def gate_named_action(self, action: str) -> bool:
        decision = self.decision_for(action)
        if not decision.allowed:
            print(f"    [GUARD] blocked '{action}': {decision.reason}")
        return decision.allowed

    # -- request pacing -----------------------------------------------------

    def gate_request(self, host: str) -> None:
        if self.dry_run:
            return
        self._phase_step()
        self.limiter.acquire(host)
        self.request_count += 1
