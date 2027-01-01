#!/usr/bin/env python3
"""Seed an authenticated session by hand (Termux path — no Playwright).

Log into the target in your phone browser, copy the session cookie
(Firefox: three-dot menu > 'Site settings'/cookies, or remote-debug from
a PC if needed), then:

    python3 scripts/seed-session.py \
        --config config.yaml \
        --label attacker \
        --email 0xflux_4hm@intigriti.me \
        --cookie "PHPSESSID=abc123def" \
        [--cookie "other=456"]

Repeat with --label victim and a second own account, then run:

    python3 run.py --config config.yaml --phases find,prove,report

The IDOR / flows / cache-deception phases will then run authenticated.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.config import load_config, workspace_dir      # noqa: E402
from core.state import State                            # noqa: E402


def parse_cookie(name_value: str):
    name, _, value = name_value.partition("=")
    if not value:
        raise SystemExit(f"cookie must be NAME=VALUE, got {name_value!r}")
    return name.strip(), value.strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--label", required=True,
                    help="attacker or victim (two owned accounts)")
    ap.add_argument("--email", required=True)
    ap.add_argument("--cookie", action="append", default=[],
                    help="NAME=VALUE (repeatable)")
    args = ap.parse_args()

    cfg = load_config(args.config)
    cookies = {}
    for raw in args.cookie:
        k, v = parse_cookie(raw)
        cookies[k] = v
    if not cookies:
        raise SystemExit("at least one --cookie NAME=VALUE is required")

    ws = workspace_dir(cfg)
    state = State(os.path.join(ws, "state.db"))
    state.save_session(cfg.root_domain, args.email, args.label,
                       {"cookies": cookies, "manual": True})
    sessions = state.sessions()
    state.close()
    print(f"seeded session '{args.label}' for {args.email} "
          f"({len(cookies)} cookie(s)) — {len(sessions)} session(s) in state")
    if {s["label"] for s in sessions} >= {"attacker", "victim"}:
        print("attacker+victim pair present: IDOR phase will run")
    return 0


if __name__ == "__main__":
    sys.exit(main())
