#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

echo "1/2 Running Z3 SMT formal security verification..."
if command -v uv >/dev/null 2>&1; then
  uv run --with z3-solver python3 formal_verification/verify_ztds_arc_z3.py
elif [ -x "/Users/ilya/.local/bin/uv" ]; then
  /Users/ilya/.local/bin/uv run --with z3-solver python3 formal_verification/verify_ztds_arc_z3.py
else
  python3 formal_verification/verify_ztds_arc_z3.py
fi

echo "2/2 Checking ProVerif binary..."
PROVERIF_BIN="${PROVERIF_BIN:-$(command -v proverif || true)}"
if [ -z "$PROVERIF_BIN" ] && [ -x "/Users/ilya/.local/bin/proverif" ]; then
  PROVERIF_BIN="/Users/ilya/.local/bin/proverif"
fi
if [ -n "$PROVERIF_BIN" ]; then
  {
    echo "# ProVerif Live Verification Output"
    echo "# Timestamp (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "# Command: $PROVERIF_BIN formal_verification/ztds_arc.pv"
    echo "# Version: $($PROVERIF_BIN -help | head -n 1)"
    echo ""
    "$PROVERIF_BIN" formal_verification/ztds_arc.pv
  } | tee formal_verification/proverif_verification_output.txt
else
  echo "ProVerif binary not installed on this host; specification saved at formal_verification/ztds_arc.pv"
fi
