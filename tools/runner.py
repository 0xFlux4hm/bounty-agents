"""Safe subprocess runner for external tools (ffuf, dalfox, arjun, ...).

Behaviours:
  * tool presence detection (PATH + configured overrides)
  * hard timeouts
  * output captured into the per-target loot directory
  * --dry-run mode: commands are printed but never executed
"""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import time
from dataclasses import dataclass


@dataclass
class RunResult:
    command: str
    ok: bool
    returncode: int
    stdout: str = ""
    stderr: str = ""
    dry: bool = False
    duration: float = 0.0


class ToolRunner:
    def __init__(self, dry_run: bool = False, tool_paths: dict = None,
                 loot_dir: str = "loot"):
        self.dry_run = dry_run
        self.tool_paths = dict(tool_paths or {})
        self.loot_dir = loot_dir
        os.makedirs(loot_dir, exist_ok=True)
        self._cache = {}

    def has(self, tool: str) -> bool:
        """True if the tool is available (configured path or on PATH)."""
        if tool in self._cache:
            return self._cache[tool]
        path = self.tool_paths.get(tool) or shutil.which(tool)
        found = bool(path) and os.path.isfile(path or "")
        self._cache[tool] = found
        return found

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
