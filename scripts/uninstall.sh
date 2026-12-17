#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR="${HOME}/.aph"
CONFIRM=0
CLEAN_BUILD=0

while [ $# -gt 0 ]; do
  case "$1" in
    --confirm)
      CONFIRM=1
      shift
      ;;
    --clean-build)
      CLEAN_BUILD=1
      shift
      ;;
    --prefix)
      if [ $# -lt 2 ]; then
        echo "错误 / Error: --prefix 需要目录参数 / requires a directory path" >&2
        exit 2
      fi
      INSTALL_DIR="$2"
      shift 2
      ;;
    -h|--help)
      echo "用法 / Usage: $0 [--confirm] [--clean-build] [--prefix <dir>]"
      exit 0
      ;;
    *)
      echo "未知参数 / Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [ "$CONFIRM" -ne 1 ]; then
  echo "演习模式：未删除任何文件或修改 Shell 配置。传入 --confirm 可卸载全局 APH 命令并保留 audit.jsonl / state.toml。"
  echo "Dry-run: pass --confirm to remove installed APH binary/assets and shell PATH block (audit.jsonl & state.toml preserved)."
  echo "可选传入 --clean-build 清理仓库 target/ 目录。 / Pass --clean-build to also clean Cargo target/."
  exit 0
fi

MARKER_START="# >>> APH (Agent Privacy Hooks) >>>"
MARKER_END="# <<< APH (Agent Privacy Hooks) <<<"

for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.profile"; do
  if [ -f "$rc" ] && grep -Fq "$MARKER_START" "$rc"; then
    tmp_file="${rc}.aph.tmp.$$"
    awk -v s="$MARKER_START" -v e="$MARKER_END" '
      $0 == s { skip = 1; next }
      $0 == e { skip = 0; next }
      !skip { print }
    ' "$rc" > "$tmp_file"
    mv "$tmp_file" "$rc"
    echo "已移除 Shell PATH 配置块 / Removed PATH block from: $rc"
  fi
done

if [ -L "$HOME/.local/bin/aph" ]; then
  rm -f "$HOME/.local/bin/aph"
  echo "已移除软链接 / Removed symlink: $HOME/.local/bin/aph"
fi

for dir_name in bin policies rules hooks adapters; do
  if [ -e "$INSTALL_DIR/$dir_name" ]; then
    rm -rf "$INSTALL_DIR/$dir_name"
    echo "已移除 / Removed: $INSTALL_DIR/$dir_name"
  fi
done

if [ "$CLEAN_BUILD" -eq 1 ]; then
  cd "$ROOT_DIR"
  cargo clean
  echo "已清理编译产物 / Cleaned Cargo build artifacts."
fi

echo "卸载完成（已保留审计日志 audit.jsonl、策略状态 state.toml 与原有 ~/.claude/hooks/）。"
echo "Uninstall complete (audit.jsonl, state.toml, and ~/.claude/hooks/ preserved)."
