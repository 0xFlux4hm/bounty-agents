"""Doctrine layer (skills) — methodology lives OUTSIDE agent prompts.

Each phase loads its SKILL doctrine at runtime, `bb-scope` ALWAYS first
(principle layer 6). Doctrine files are plain markdown: they can evolve
without touching code. The brain's LLM prompts are prefixed with the
loaded doctrine so judgment calls follow the same doctrine as probes.
If `skills/bb-methodology.md` exists (drop the raw methodology there),
it is appended to the find-phase doctrine.
"""
from __future__ import annotations

import os

SKILLS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "skills")


def load_skill(name: str) -> str:
    path = os.path.join(SKILLS_DIR, f"{name}.md")
    if not os.path.isfile(path):
        return ""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def load_doctrine(phase: str) -> str:
    """bb-scope first, then the phase skill (+ raw methodology if the
    operator dropped one in)."""
    parts = [load_skill("bb-scope")]
    mapping = {
        "connect": ["bb-connect"], "map": ["bb-map"],
        "find": ["bb-find"], "prove": ["bb-prove"],
        "chain": ["bb-chain"], "fix": ["bb-fix"],
        "report": ["bb-report"], "learn": ["bb-learn"],
    }
    for skill in mapping.get(phase, []):
        parts.append(load_skill(skill))
    if phase == "find":
        raw = load_skill("bb-methodology")
        if raw:
            parts.append(raw[:60000])
    return "\n\n---\n\n".join(p for p in parts if p.strip())
