#!/usr/bin/env python3
"""bounty-agents — autonomous bug bounty hunting pipeline.

Usage:
    python3 run.py --config config.yaml                # full pipeline
    python3 run.py --config config.yaml --dry-run      # rehearse, no traffic
    python3 run.py --config config.yaml --phases recon,discovery
    python3 run.py --config config.yaml --offline      # rule-brain, no LLM
"""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.config import load_config            # noqa: E402
from core.orchestrator import Orchestrator, build_context, PHASES  # noqa: E402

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
    parser.add_argument("--phases", default=",".join(PHASES),
                        help=f"comma-separated subset of: {','.join(PHASES)}")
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

    phases = [p.strip() for p in args.phases.split(",") if p.strip()]
    bad = [p for p in phases if p not in PHASES]
    if bad:
        parser.error(f"unknown phases: {bad}; valid: {PHASES}")

    ctx = build_context(cfg, dry_run=args.dry_run, offline=args.offline)
    orchestrator = Orchestrator(ctx, phases=phases)
    orchestrator.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
