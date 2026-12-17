#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "正在编译 Agent Privacy Hooks (APH) / Building APH Rust workspace..."
cd "$ROOT_DIR"
if [[ "${1:-}" == "--release" ]]; then
  cargo build --release --workspace
  BIN_PATH="$ROOT_DIR/target/release/aph"
else
  cargo build --workspace
  BIN_PATH="$ROOT_DIR/target/debug/aph"
fi
echo "编译完成 / Build succeeded: $BIN_PATH"
"$BIN_PATH" doctor
echo ""
echo "说明：本脚本默认不改动现有的 ~/.claude/hooks/。请参考 adapters/ 接入各 Agent。"
echo "Note: Existing ~/.claude/hooks/ files remain untouched. See adapters/ to wire each agent."
