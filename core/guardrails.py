"""Guardrails: rate limiting, technique policy gates, denial logging.

The guardrails module is what makes it safe to let agents run unattended:

  * RateLimiter   — per-host pacing + per-minute and global request budgets
  * Guard         — named technique gates (DoS, email bombing, brute force,
                    destructive actions) that are DENIED by default and only
                    open when the program policy (and your config) allows.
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


# Named techniques -> policy flag that unlocks them.
# Anything not listed here is allowed by default (normal read-only probing).
PROHIBITED_BY_DEFAULT = {
    "dos_upload": "allow_dos_tests",        # large-file / pixel flood
    "pixel_flood": "allow_dos_tests",
    "large_file_dos": "allow_dos_tests",
    "zip_bomb": "allow_dos_tests",
    "email_bombing": "allow_email_bombing",  # reset-link / OTP SMS spam
    "bruteforce_others": "allow_bruteforce_others",
    "destructive": "allow_destructive",      # file overwrite, deletions
    "file_overwrite": "allow_destructive",
    # own-account wrong-password repetition (can lock your own account)
    "ratelimit_probe": "allow_ratelimit_probe",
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
        """Block until a request slot for `host` is available.
        Returns the number of seconds slept."""
        if self._total >= self.max_total:
            raise RuntimeError(
                f"global request budget exhausted ({self.max_total}); "
                "stopping to respect the target")
        slept = 0.0
        now = time.monotonic()

        # per-host min interval
        last = self._last.get(host)
        if last is not None:
            wait = self.min_interval - (now - last)
            if wait > 0:
                time.sleep(wait)
                slept += wait
                now = time.monotonic()

        # per-host sliding window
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

    # -- technique gates ----------------------------------------------------

    def decision_for(self, action: str) -> ActionDecision:
        flag = PROHIBITED_BY_DEFAULT.get(action)
        if flag is None:
            return ActionDecision(True, action, "not a gated technique")
        allowed = bool(getattr(self.policy, flag, False))
        if allowed:
            return ActionDecision(True, action,
                                  f"policy flag {flag} is enabled — confirm "
                                  "the program allows this before proceeding")
        reason = (f"action '{action}' is gated: policy flag '{flag}' is "
                  "false (most bug bounty programs prohibit this class of "
                  "test; enable only with explicit program permission)")
        self.denied.append({"action": action, "reason": reason,
                            "ts": time.strftime("%Y-%m-%d %H:%M:%S")})
        return ActionDecision(False, action, reason)

    def action_allowed(self, action: str) -> bool:
        return self.decision_for(action).allowed

    def gate_named_action(self, action: str) -> bool:
        """Check + log a named action. Returns True if permitted."""
        decision = self.decision_for(action)
        if not decision.allowed:
            print(f"    [GUARD] blocked '{action}': {decision.reason}")
        return decision.allowed

    # -- request pacing -----------------------------------------------------

    def gate_request(self, host: str) -> None:
        if self.dry_run:
            return
        self.limiter.acquire(host)
        self.request_count += 1
