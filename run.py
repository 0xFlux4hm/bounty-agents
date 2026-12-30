#!/usr/bin/env python3
"""bounty-agents — autonomous bug bounty hunting pipeline.

Usage:
    python3 run.py --config config.yaml            # full pipeline:
                                                   # connect->map->find->
                                                   #   prove->chain->fix->
                                                   #   report->learn
    python3 run.py --config config.yaml --dry-run  # rehearse, no traffic
    python3 run.py --config config.yaml --phases find,prove
    python3 run.py --config config.yaml --offline   # rule-brain, no LLM
    python3 run.py --config config.yaml --t2       # operator approval for
                                                   # tier-2 techniques

Old worker names still resolve (recon->map, vuln/idor/flows->find,
triage->prove, auth->connect, discovery->map, waf->find).
"""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.config import load_config            # noqa: E402
from core.orchestrator import (Orchestrator, build_context, PIPELINE,
                               ALIASES)        # noqa: E402

BANNER = r"""
  ____                   _   _                       _
 | __ ) _   _  ___ _ __ | |_| |__  _   _ _ __   ___| |__
 |  _ \| | | |/ _ \ '_ \| __| '_ \| | | | '_ \ / __| '_ \
 | |_) | |_| |  __/ | | | |_| | | | |_| | | | | (__| | | |
 |____/ \__,_|\___|_| |_|\__|_| |_|\__,_|_| |_|\___|_| |_|
        autonomous bug bounty agents :: authorized targets only
"""


def main() -> int:
    parser = argparse.ArgumentParser(
        description="bounty-agents — autonomous bug bounty pipeline")
    parser.add_argument("--config", default="config.yaml",
                        help="YAML config path (default config.yaml)")
    parser.add_argument("--phases", default=",".join(PIPELINE),
                        help=f"comma-separated subset of: "
                              f"{','.join(PIPELINE)} (aliases: "
                              f"{', '.join(sorted(ALIASES))})")
    parser.add_argument("--t2", action="store_true",
                        help="operator approval for tier-2 techniques "
                             "this run (still requires their program-"
                             "permission flags in config)")
    parser.add_argument("--dry-run", action="store_true",
                        help="rehearse: log every request/command, "
                             "send no traffic, run no tools")
    parser.add_argument("--offline", action="store_true",
                        help="skip the LLM brain, use rule-based fallback")
    parser.add_argument("--target", default=None,
                        help="override root domain from CLI")
    args = parser.parse_args()

    print(BANNER)

    cfg_path = args.config
    if not os.path.isfile(cfg_path):
        example = os.path.join(os.path.dirname(
            os.path.abspath(__file__)), "config.example.yaml")
        if os.path.isfile(example):
            print(f"[!] config '{cfg_path}' not found — running on the "
                  f"example config (dry-run style placeholder values).")
            cfg_path = example
            args.dry_run = True
    cfg = load_config(cfg_path, dry_run=args.dry_run,
                     root_domain_override=args.target)

    if not args.dry_run:
        confirm = input(
            f"Confirm: {cfg.root_domain} is IN SCOPE of an authorized "
            f"bug bounty program and automated testing is allowed "
            f"[yes/N] ").strip().lower()
        if confirm not in ("y", "yes"):
            print("aborted — no authorization confirmation.")
            return 1

    if args.t2:
        cfg.policy.escalation_tier = 2
        print("[i] operator approval granted: escalation_tier=2 (T2 "
              "techniques still need their program-permission flags)")

    phases = []
    for raw in (p.strip() for p in args.phases.split(",") if p.strip()):
        phases.append(ALIASES.get(raw, raw))
    # collapse duplicates while preserving order (recon,discovery -> map)
    seen = set()
    phases = [p for p in phases if not (p in seen or seen.add(p))]
    bad = [p for p in phases if p not in PIPELINE and p != "triage"]
    if bad:
        parser.error(f"unknown phases: {bad}; valid: {PIPELINE}")

    ctx = build_context(cfg, dry_run=args.dry_run, offline=args.offline)
    orchestrator = Orchestrator(ctx, phases=phases)
    orchestrator.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
