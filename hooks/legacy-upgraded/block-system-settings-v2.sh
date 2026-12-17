#!/usr/bin/env bash
# APH v2 drop-in upgrade for ~/.claude/hooks/block-system-settings.sh
# Delegates to Pure Safe Rust `aph check` (fail-closed, zero raw command logging,
# detects indirect Python/Node/PowerShell/Registry/file-read identity probes).
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
APH_BIN="${APH_BIN:-$ROOT_DIR/target/release/aph}"
[ -x "$APH_BIN" ] || APH_BIN="$ROOT_DIR/target/debug/aph"
[ -x "$APH_BIN" ] || APH_BIN="$(command -v aph 2>/dev/null || true)"
POLICY_FILE="${APH_POLICY:-$ROOT_DIR/policies/research.toml}"

if [ -z "$APH_BIN" ] || [ ! -x "$APH_BIN" ]; then
  printf '{"systemMessage":"🚫 未找到 aph 引擎，按 Fail-closed 拒绝系统设置探测 / APH missing: fail-closed deny","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"APH binary missing (fail-closed)"}}\n'
  exit 0
fi

exec "$APH_BIN" check --agent claude-code --policy "$POLICY_FILE"
