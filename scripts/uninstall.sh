#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ "${1:-}" != "--confirm" ]]; then
  echo "演习模式：未删除任何文件。传入 --confirm 可清理 target/。 / Dry-run: pass --confirm to clean target/."
  exit 0
fi
cd "$ROOT_DIR"
cargo clean
echo "已清理编译产物 / Cleaned Cargo build artifacts."
