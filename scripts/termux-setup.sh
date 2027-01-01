#!/data/data/com.termux/files/usr/bin/bash
# Termux bootstrap for bounty-agents (run inside Termux):
#   bash termux-setup.sh
#
# Installs: python, git, curl, dig (dnsutils) — everything the pure-Python
# pipeline needs. Playwright/Chromium is NOT available on Termux: the auth
# phase self-skips; seed sessions by hand with scripts/seed-session.py.
set -e

echo "[1/4] packages..."
pkg update -y
pkg install -y python git curl dnsutils openssh

echo "[2/4] python deps..."
pip install --upgrade pip
pip install pyyaml requests

echo "[3/4] clone..."
if [ ! -d bounty-agents ]; then
  git clone https://github.com/0xFlux4hm/bounty-agents.git
fi
cd bounty-agents
python3 -m compileall -q . && echo "    code OK"

echo "[4/4] config..."
if [ ! -f config.yaml ]; then
  cp config.probiller.yaml config.yaml
  echo "    config.yaml created from config.probiller.yaml"
  echo "    -> edit auth: (register_url/login_url) before the authed pass"
fi

echo
echo "done. next:"
echo "  cd bounty-agents"
echo "  python3 run.py --config config.yaml --dry-run        # rehearse"
echo "  python3 run.py --config config.yaml --offline       # fuel run (CDX!)"
echo "  bash scripts/collect.sh probiller                    # bundle results"
echo "  -> paste workspace/probiller/send-back.md into the chat"
