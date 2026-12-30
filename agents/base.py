"""Agent base class + shared context object."""
from __future__ import annotations

import os
import time


class AgentContext:
    """Everything an agent needs, injected by the orchestrator."""
    def __init__(self, config, state, guard, scope, brain, client, runner,
                 workspace_dir, oob=None, doctrine=""):
        self.config = config
        self.state = state
        self.guard = guard
        self.scope = scope
        self.brain = brain
        self.client = client          # SmartClient
        self.runner = runner          # ToolRunner
        self.workspace = workspace_dir
        self.oob = oob                # OOBEndpoint or DisabledOOB
        self.doctrine = doctrine      # phase skill, bb-scope first

    @property
    def loot_dir(self):
        return os.path.join(self.workspace, "loot")

    @property
    def reports_dir(self):
        return os.path.join(self.workspace, "reports")


class Agent:
    name = "base"

    def __init__(self, ctx: AgentContext):
        self.ctx = ctx
        self.started = None

    def log(self, msg: str):
        stamp = time.strftime("%H:%M:%S")
        print(f"[{stamp}][{self.name}] {msg}")
        try:
            self.ctx.state.add_event(self.name, msg)
        except Exception:  # noqa: BLE001
            pass

    def run(self, **kwargs) -> dict:
        raise NotImplementedError

    def _summary(self, **kv) -> dict:
        base = {"agent": self.name, "ok": True}
        base.update(kv)
        return base

    def _fail(self, reason: str) -> dict:
        self.log(f"failed: {reason}")
        return {"agent": self.name, "ok": False, "reason": reason}
