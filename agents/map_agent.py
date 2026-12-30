"""Map agent — pipeline state 2: delegates to recon + discovery.

The map phase produces the attack surface, not verdicts. Delegates (in order):
  * ReconAgent  — subdomains (crt.sh passive + tools), live filtering,
                  takeover check, URL harvesting
  * DiscoveryAgent — parameters, paths, JS endpoint/secret mining
  * JsAgent     — deep JS analysis (doctrine bb-js): sourcemap recovery,
                  endpoint/GraphQL/WebSocket extraction, secret
                  signatures, DOM-XSS source/sink pairing, auth-logic
                  markers, internal hosts, feature flags
All write into the shared state (the evidence bus).
"""
from __future__ import annotations

from agents.base import Agent
from agents.discovery_agent import DiscoveryAgent
from agents.js_agent import JsAgent
from agents.recon_agent import ReconAgent


class MapAgent(Agent):
    name = "map"

    def run(self, **kwargs) -> dict:
        out = {}
        for cls in (ReconAgent, DiscoveryAgent, JsAgent):
            try:
                out[cls.name] = cls(self.ctx).run()
            except Exception as exc:  # noqa: BLE001 — fault isolation
                out[cls.name] = {"agent": cls.name, "ok": False,
                                 "reason": str(exc)}
                self.log(f"{cls.name} failed: {exc}")
        s = self.ctx.state.summary()
        return self._summary(subdomains=s["subdomains"], urls=s["urls"],
                            params=s["params"],
                            delegates={k: bool(v.get("ok", True))
                                       for k, v in out.items()})
