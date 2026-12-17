#!/usr/bin/env bash
# Thin cross-agent PreToolUse adapter invoking Pure Safe Rust `aph check`.
# Fail-closed: missing binary or parse error emits an explicit deny decision.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
APH_BIN="${APH_BIN:-$ROOT_DIR/target/release/aph}"
if [ ! -x "$APH_BIN" ] && [ -x "$ROOT_DIR/target/debug/aph" ]; then
  APH_BIN="$ROOT_DIR/target/debug/aph"
fi
if [ ! -x "$APH_BIN" ] && command -v aph >/dev/null 2>&1; then
  APH_BIN="$(command -v aph)"
fi

POLICY_FILE="${APH_POLICY:-$ROOT_DIR/policies/research.toml}"

if [ ! -x "$APH_BIN" ]; then
  printf '{"systemMessage":"🚫 未找到 aph 策略引擎，执行 Fail-closed 拦截 / APH binary missing: fail-closed deny","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"APH binary missing (fail-closed)"},"decision":"deny","reason":"APH binary missing (fail-closed)"}\n'
  exit 0
fi

exec "$APH_BIN" check --policy "$POLICY_FILE" "$@"
