#!/usr/bin/env bash
# Thin PostToolUse sanitizer adapter invoking `aph sanitize`.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
APH_BIN="${APH_BIN:-$ROOT_DIR/target/release/aph}"
[ -x "$APH_BIN" ] || APH_BIN="$ROOT_DIR/target/debug/aph"
if [ ! -x "$APH_BIN" ]; then
  echo '{}'
  exit 0
fi
exec "$APH_BIN" sanitize
