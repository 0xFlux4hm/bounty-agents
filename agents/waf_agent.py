"""WAF agent — fingerprinting + adaptive strategy from observed blocks.

Reads the block events the SmartClient recorded and:
  * runs wafw00f when installed (per live root)
  * reports which hosts are being blocked and how hard
  * slows the global rate limiter when pressure is detected
  * writes a waf-strategy.md so you know what the client adapted to
"""
from __future__ import annotations

import os
import time

from agents.base import Agent
import tools.commands as cmds


class WafAgent(Agent):
    name = "waf"
    MAX_FINGERPRINT_ROOTS = 15

    def run(self, **kwargs) -> dict:
        client = self.ctx.client
        blocked = client.blocked_hosts()

        fingerprints = {}
        if self.ctx.runner.has("wafw00f"):
            for root in self._live_roots(self.MAX_FINGERPRINT_ROOTS):
                result = self.ctx.runner.run(
                    cmds.cmd_wafw00f(root), timeout=120)
                if result.ok:
                    for line in result.stdout.splitlines():
                        if "is behind" in line:
                            fingerprints[root] = line.strip()
                            break

        if blocked:
            self._adapt(blocked)
        else:
            self.log("no blocks observed — pressure is low")

        self._write_strategy(blocked, fingerprints)
        return self._summary(
            blocked_hosts=len(blocked), fingerprints=len(fingerprints))

    def _live_roots(self, limit):
        roots, seen = [], set()
        for url in self.ctx.state.urls():
            parts = urlsplit_root(url)
            if parts and parts not in seen:
                seen.add(parts)
                roots.append(parts)
        return roots[:limit]

    def _adapt(self, blocked):
        """Exponential pressure: the more a host blocks us, the slower we
        go globally. This is deliberately conservative — getting IP-banned
        mid-run is worse than going slow."""
        policy = self.ctx.config.policy
        total_blocks = sum(s.get("blocked", 0) for s in blocked.values())
        if total_blocks > 20:
            factor = 3
        elif total_blocks > 5:
            factor = 2
        else:
            factor = 1
        if factor > 1:
            old = self.ctx.guard.limiter.min_interval
            self.ctx.guard.limiter.min_interval = min(old * factor, 6.0)
            self.log(f"WAF pressure ({total_blocks} blocks): pacing "
                     f"{old:.2f}s -> "
                     f"{self.ctx.guard.limiter.min_interval:.2f}s")
        for host, st in blocked.items():
            self.log(f"host {host}: {st.get('blocked', 0)} blocks, "
                     f"cooldown {st.get('backoff', 0)}s")

    def _write_strategy(self, blocked, fingerprints):
        os.makedirs(self.ctx.reports_dir, exist_ok=True)
        path = os.path.join(self.ctx.reports_dir, "waf-strategy.md")
        lines = [
            "# WAF / anti-bot strategy report",
            f"_generated {time.strftime('%Y-%m-%d %H:%M:%S')}_", "",
            "## Fingerprints", "",
        ]
        lines += [f"- {h}: {info}" for h, info in fingerprints.items()] or \
            ["- (wafw00f not installed or no matches)"]
        lines += ["", "## Blocked hosts", ""]
        lines += [f"- `{h}` — {s.get('blocked', 0)} blocks, "
                  f"backoff {s.get('backoff', 0)}s"
                  for h, s in blocked.items()] or ["- none"]
        lines += [
            "", "## Automatic adaptations", "",
            "- per-host exponential cooldown (SmartClient)",
            "- User-Agent rotation on every request",
            "- proxy rotation after each block" +
            ("" if self.ctx.client.proxies else " (no proxies configured)"),
            "- global pacing slowdown under sustained pressure", "",
        ]
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        self.log(f"waf strategy written to {path}")


def urlsplit_root(url):
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(url)
        return f"{parts.scheme}://{parts.netloc}" if parts.netloc else None
    except ValueError:
        return None
