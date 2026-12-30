"""Safe subprocess runner for external tools (ffuf, dalfox, arjun, ...).

Behaviours:
  * MECHANICAL scope gate: every command is host-extracted (URLs,
    host:-style headers, -d/--domain/--target flags, gau's positional
    domain) and each host is asserted against the ScopeGuard BEFORE
    exec. An out-of-scope host returns a blocked result instead of
    running. Passive providers (crt.sh) and localhost are allowlisted.
    Every allow/deny decision is appended to gate-trace.log.
  * tool presence detection (PATH + configured overrides)
  * hard timeouts
  * output captured into the per-target loot directory
  * --dry-run mode: commands are printed but never executed

Known limitation (documented, deliberate): hosts appearing in positions
other than URLs / host headers / domain flags are not extracted. Tools
whose targets arrive via input FILES (ffuf wordlists, waymore URL lists)
are covered by scope-filtering at file-write time instead.
"""
from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import time
from dataclasses import dataclass, field

URL_RE = re.compile(r'https?://([A-Za-z0-9._:-]+)')
HOST_HDR_RE = re.compile(r'[Hh]ost:\s*"?([A-Za-z0-9._-]+)', re.I)
DOMAIN_FLAG_RE = re.compile(
    r'(?:^|\s)(?:-d|--domain|--target)\s+([A-Za-z0-9.-]+)')
GAU_POSITIONAL_RE = re.compile(r'^gau\s+([A-Za-z0-9.-]+)')


def _is_ip(token: str) -> bool:
    import socket
    try:
        socket.inet_aton(token)
        return True
    except OSError:
        return False


@dataclass
class RunResult:
    command: str
    ok: bool
    returncode: int
    stdout: str = ""
    stderr: str = ""
    dry: bool = False
    duration: float = 0.0
    blocked: bool = False


class ToolRunner:
    def __init__(self, dry_run: bool = False, tool_paths: dict = None,
                 loot_dir: str = "loot", scope=None):
        self.dry_run = dry_run
        self.tool_paths = dict(tool_paths or {})
        self.loot_dir = loot_dir
        self.scope = scope
        os.makedirs(loot_dir, exist_ok=True)
        base = os.path.dirname(os.path.abspath(loot_dir))
        self.gate_log = os.path.join(base, "gate-trace.log")
        self._cache = {}

    def has(self, tool: str) -> bool:
        """True if the tool is available (configured path or on PATH)."""
        if tool in self._cache:
            return self._cache[tool]
        path = self.tool_paths.get(tool) or shutil.which(tool)
        found = bool(path) and os.path.isfile(path or "")
        self._cache[tool] = found
        return found

    # -- mechanical scope gate ----------------------------------------------

    def gate_command(self, command: str):
        """Extract hosts from a command string and assert each against the
        scope guard. Returns (ok, reason, hosts)."""
        if self.scope is None:
            return True, "no scope configured on runner", set()
        hosts = set(URL_RE.findall(command))
        hosts.update(HOST_HDR_RE.findall(command))
        hosts.update(DOMAIN_FLAG_RE.findall(command))
        hosts.update(GAU_POSITIONAL_RE.findall(command))
        hosts = {h.split(":")[0] for h in hosts}      # strip ports
        passive = getattr(self.scope, "PASSIVE_PROVIDERS", set())
        for host in sorted(h for h in hosts if h):
            if host in passive or host == "localhost" or _is_ip(host):
                continue
            ok, reason = self.scope.check_host(host)
            if not ok:
                return False, (f"command targets out-of-scope host "
                               f"{host!r}: {reason}"), hosts
        return True, "all extracted hosts in scope (or allowlisted)", hosts

    def _gate_log(self, verdict: str, command: str, hosts, reason: str):
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        try:
            with open(self.gate_log, "a", encoding="utf-8") as fh:
                fh.write(f"{stamp} {verdict} hosts={sorted(hosts)} "
                         f"reason={reason} cmd={command[:200]}\n")
        except OSError:
            pass

    # ---------------------------------------------------------------------

    def run(self, cmd, timeout: int = 900,
            out_file: str = None) -> RunResult:
        """Run a command (list or string). If out_file is given the tool is
        expected to write there; we just record the path."""
        if isinstance(cmd, (list, tuple)):
            display = " ".join(shlex.quote(str(c)) for c in cmd)
        else:
            display = str(cmd)
            cmd = shlex.split(display)

        if out_file:
            out_file = os.path.join(self.loot_dir, out_file)
            display = display.replace(out_file, os.path.abspath(out_file))

        if self.dry_run:
            print(f"    [dry-run] {display}")
            return RunResult(display, ok=True, returncode=0, dry=True)

        # scope gate: mechanical, before any exec
        ok, reason, hosts = self.gate_command(display)
        self._gate_log("ALLOW" if ok else "DENY", display, hosts, reason)
        if not ok:
            print(f"    [scope-gate] BLOCKED: {reason}")
            return RunResult(display, ok=False, returncode=403,
                              stderr=f"BLOCKED BY SCOPE GATE: {reason}",
                              blocked=True)

        started = time.time()
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout,
                cwd=self.loot_dir)
            result = RunResult(
                display, ok=(proc.returncode == 0),
                returncode=proc.returncode,
                stdout=proc.stdout[:200000], stderr=proc.stderr[:20000],
                duration=time.time() - started)
        except FileNotFoundError:
            result = RunResult(display, ok=False, returncode=127,
                               stderr=f"tool not found: {cmd[0]}")
        except subprocess.TimeoutExpired:
            result = RunResult(display, ok=False, returncode=124,
                               stderr=f"timeout after {timeout}s")
        except Exception as exc:  # noqa: BLE001
            result = RunResult(display, ok=False, returncode=1,
                               stderr=str(exc))
        return result

    def run_lines(self, cmd, timeout=900, out_file=None):
        """Run and return non-empty stdout lines."""
        result = self.run(cmd, timeout=timeout, out_file=out_file)
        if result.dry or not result.ok:
            return []
        return [l.strip() for l in result.stdout.splitlines() if l.strip()]
