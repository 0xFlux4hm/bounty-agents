#!/data/data/com.termux/files/usr/bin/bash
# Bundle a run's key artifacts into one pasteable file for analysis:
#   bash scripts/collect.sh <target-name>
# -> workspace/<target>/send-back.md
set -e
cd "$(dirname "$0")/.."
TARGET="${1:?usage: collect.sh <target-name> (e.g. probiller)}"
WS="workspace/$TARGET"
OUT="$WS/send-back.md"

{
  echo "# bounty-agents send-back :: $TARGET"
  echo "_generated $(date '+%Y-%m-%d %H:%M:%S')_"
  echo
  for f in learnings.md js-analysis.md candidates.md AUTHORIZATION.md; do
    [ -f "$WS/$f" ] && { echo "## $f"; echo '```'; cat "$WS/$f"; echo '```'; echo; }
  done
  for f in reports/index.md reports/waf-strategy.md reports/chains.md \
           reports/remediation.md; do
    [ -f "$WS/$f" ] && { echo "## $f"; echo '```'; cat "$WS/$f"; echo '```'; echo; }
  done
  # findings table straight from state
  echo "## findings (raw)"
  echo '```'
  python3 -I -c "
import sqlite3
db = sqlite3.connect('$WS/state.db')
rows = db.execute('SELECT id, vuln_type, severity, confidence, status, url FROM findings ORDER BY id').fetchall()
print(f'{len(rows)} findings')
for r in rows:
    print(f'  #{r[0]} {r[1]} sev={r[2]} conf={r[3]} status={r[4]} {r[5][:80]}')
" 2>/dev/null || echo "(state.db not readable)"
  echo '```'
  echo
  # passive-fuel evidence: the CDX/OTX/urlscan yield lines from the run log
  echo "## passive intel yield (from run log)"
  echo '```'
  grep -hE "passive URL intel|CDX harvest|OTX|urlscan|collected URLs" \
    "$WS"/../../*.log 2>/dev/null | tail -8 || true
  echo '```'
} > "$OUT"

# keep it paste-sized: trim to the most recent 400 lines
total=$(wc -l < "$OUT")
if [ "$total" -gt 400 ]; then
  head -n 380 "$OUT" > "$OUT.tmp" && mv "$OUT.tmp" "$OUT"
  echo "…[trimmed $(($total-380)) lines]" >> "$OUT"
fi
echo "bundled: $OUT ($total lines) — paste it into the chat"
