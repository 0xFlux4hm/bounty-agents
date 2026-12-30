"""Guardrails: rate limiting, technique gates, step budgets.

Technique authorization is SINGLE-KEYED: the operator's config.yaml IS
the authorization record. A gated class (DoS, email bombing, brute,
destructive, own-account lockout probes) is enabled by its policy flag
and by nothing else — no second approval key, no interactive prompts.

  * RateLimiter    — per-host pacing + budgets (operator-tunable; no
                     hardcoded caps beyond config)
  * Guard          — action gates + per-phase step budgets (runaway
                     protection only) + denial logging (transparency)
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
            return ActionDecision(True, action, "not a gated technique")
        flag, tier = entry
        # Single-keyed: the operator's config IS the authorization record.
        # Flag on -> allowed; flag off -> denied (and logged). No second
        # approval key, no per-run re-confirmation.
        if not bool(getattr(self.policy, flag, False)):
            reason = (f"action '{action}' (T{tier}) is off — set "
                      f"policy.{flag}: true in config.yaml to enable it")
            self.denied.append({"action": action, "reason": reason,
                                "ts": time.strftime("%Y-%m-%d %H:%M:%S")})
            return ActionDecision(False, action, reason)
        return ActionDecision(
            True, action, f"T{tier} enabled by config flag '{flag}'")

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
