#!/usr/bin/env bash
# Optional: export reports/before_after.md to a styled HTML + PDF.
# Requires: pandoc, chromium (or google-chrome).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORT_DIR="${1:-$ROOT/reports}"
case "$REPORT_DIR" in
  /*) ;;
  *) REPORT_DIR="$ROOT/$REPORT_DIR" ;;
esac

if ! command -v pandoc >/dev/null 2>&1; then
  echo "pandoc is required for PDF export" >&2
  exit 1
fi

CHROME_BIN="${CHROME_BIN:-}"
if [ -z "$CHROME_BIN" ]; then
  if command -v chromium >/dev/null 2>&1; then
    CHROME_BIN="chromium"
  elif command -v google-chrome >/dev/null 2>&1; then
    CHROME_BIN="google-chrome"
  else
    echo "chromium or google-chrome is required for PDF export" >&2
    exit 1
  fi
fi

cd "$REPORT_DIR"
pandoc before_after.md \
  -f gfm -t html5 --standalone --embed-resources \
  --css "$ROOT/docs/report.css" \
  --metadata pagetitle="llm-security-bench 修复前后对比报告" \
  -o before_after.html

"$CHROME_BIN" --headless --no-sandbox --disable-gpu --no-pdf-header-footer \
  --print-to-pdf="$REPORT_DIR/before_after.pdf" \
  "file://$REPORT_DIR/before_after.html" >/tmp/llmsec_pdf_export.log 2>&1

echo "wrote $REPORT_DIR/before_after.html"
echo "wrote $REPORT_DIR/before_after.pdf"