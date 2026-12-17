#!/usr/bin/env bash
# Thin PostToolUse sanitizer adapter invoking `aph sanitize`.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
APH_BIN="${APH_BIN:-}"
if [ -n "$APH_BIN" ] && [ -x "$APH_BIN" ]; then
  :
elif [ -x "$ROOT_DIR/bin/aph" ]; then
  APH_BIN="$ROOT_DIR/bin/aph"
elif [ -x "$ROOT_DIR/target/release/aph" ]; then
  APH_BIN="$ROOT_DIR/target/release/aph"
elif [ -x "$ROOT_DIR/target/debug/aph" ]; then
  APH_BIN="$ROOT_DIR/target/debug/aph"
elif command -v aph >/dev/null 2>&1; then
  APH_BIN="$(command -v aph)"
else
  APH_BIN=""
fi

if [ -z "$APH_BIN" ] || [ ! -x "$APH_BIN" ]; then
  echo '{}'
  exit 0
fi
exec "$APH_BIN" sanitize
