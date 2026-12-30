"""Connect agent — pipeline state 1: establish authorization + access.

Principle layer 1 (authorization first): this phase runs before any
hunting and REFUSES to pass when authorization cannot be established.
It also writes the run's audit artifact (AUTHORIZATION.md).

Steps:
  1. print + record the non-negotiables (loaded before anything else)
  2. validate the authorization file (scope non-empty, no placeholder
     root domain unless dry-run, sane tier settings)
  3. probe each in-scope root once (T1) and record status
  4. delegate account preparation to the auth agent when configured
  5. write AUTHORIZATION.md (scope, tier, policy flags)
"""
from __future__ import annotations

import os
import time

from agents.base import Agent
from core.nonnegotiables import NON_NEGOTIABLES, NON_NEGOTIABLES_TEXT


class ConnectAgent(Agent):
    name = "connect"

    def run(self, **kwargs) -> dict:
        cfg = self.ctx.config
        self.log("non-negotiables (loaded first, before any instruction):")
        for i, (name, _) in enumerate(NON_NEGOTIABLES, 1):
            print(f"    {i}. {name}")
        self.ctx.state.add_event("non-negotiables", NON_NEGOTIABLES_TEXT)

        # -- authorization validation ---------------------------------
        problems = []
        if not cfg.scope_in:
            problems.append("scope.in_scope is empty")
        if cfg.root_domain in ("example.com", "") and not cfg.dry_run:
            problems.append(
                f"root_domain is the placeholder {cfg.root_domain!r} — "
                "fill config.yaml with the authorized program domain")
        tier = getattr(cfg.policy, "escalation_tier", 1)
        if tier not in (0, 1, 2):
            problems.append(f"escalation_tier must be 0/1/2, got {tier}")
        if problems:
            for p in problems:
                self.log(f"authorization problem: {p}")
            return self._fail("authorization could not be established — "
                              "run refused")
        self.log(f"authorization established: scope={cfg.scope_in}, "
                 f"tier<= {tier}, out-of-scope={cfg.scope_out or 'none'}")

        # -- connectivity (one probe per in-scope root) ----------------
        roots = sorted({f"https://{host}" for host in cfg.scope_in})
        live = 0
        for root in roots[:5]:
            try:
                resp = self.ctx.client.get(root + "/", label="connect")
            except Exception:  # noqa: BLE001
                resp = None
            if resp is not None and resp.status_code < 500:
                live += 1
                self.ctx.state.add_url(root + "/", "connect",
                                       status=resp.status_code)
        self.log(f"connectivity: {live}/{len(roots)} roots reachable")

        # -- account preparation (delegate to auth agent) --------------
        auth_note = "skipped (no register_url configured)"
        if cfg.policy.allow_auto_registration and \
                (cfg.auth or {}).get("register_url"):
            try:
                from agents.auth_agent import AuthAgent
                result = AuthAgent(self.ctx).run()
                auth_note = ("accounts ready: "
                             + ",".join(result.get("accounts", []))
                             ) if result.get("ok") else \
                    f"failed: {result.get('reason')}"
            except Exception as exc:  # noqa: BLE001
                auth_note = f"failed: {exc}"
        elif self.ctx.state.sessions():
            auth_note = (f"{len(self.ctx.state.sessions())} session(s) "
                         "already in state (resumed)")
        self.log(f"account preparation: {auth_note}")

        self._write_authorization(tier, live, len(roots), auth_note)
        return self._summary(live_roots=live, tier=tier,
                            accounts=auth_note)

    def _write_authorization(self, tier, live, total, auth_note):
        os.makedirs(self.ctx.workspace, exist_ok=True)
        path = os.path.join(self.ctx.workspace, "AUTHORIZATION.md")
        cfg = self.ctx.config
        lines = [
            "# Run authorization (audit artifact)",
            f"_generated {time.strftime('%Y-%m-%d %H:%M:%S')}_", "",
            "## Non-negotiables", "", NON_NEGOTIABLES_TEXT, "",
            "## Scope", "",
            "- in scope: " + ", ".join(cfg.scope_in),
            "- out of scope: " + (", ".join(cfg.scope_out) or "(none)"),
            "- allowed schemes: " + ", ".join(cfg.allowed_schemes), "",
            "## Escalation", "",
            f"- operator-approved tier: T{tier}",
            "- T2 techniques additionally require their program-permission "
            "flags in config", "",
            "## Run facts", "",
            f"- connectivity: {live}/{total} roots reachable",
            f"- accounts: {auth_note}",
            f"- dry-run: {cfg.dry_run}", "",
            "The scope gate is mechanical: every HTTP request and every "
            "subprocess command is checked against the scope above "
            "before execution; decisions are in gate-trace.log.", "",
        ]
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        self.log(f"authorization artifact: {path}")
