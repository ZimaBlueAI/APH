#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR="${HOME}/.aph"
BUILD_MODE="release"
MODIFY_PATH=1

while [ $# -gt 0 ]; do
  case "$1" in
    --release)
      BUILD_MODE="release"
      shift
      ;;
    --debug)
      BUILD_MODE="debug"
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
    --no-path)
      MODIFY_PATH=0
      shift
      ;;
    -h|--help)
      echo "用法 / Usage: $0 [--release|--debug] [--prefix <dir>] [--no-path]"
      exit 0
      ;;
    *)
      echo "未知参数 / Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

echo "正在编译 Agent Privacy Hooks (APH) / Building APH Rust workspace..."
cd "$ROOT_DIR"
if [ "$BUILD_MODE" = "release" ]; then
  cargo build --release --workspace
  BUILT_BIN="$ROOT_DIR/target/release/aph"
else
  cargo build --workspace
  BUILT_BIN="$ROOT_DIR/target/debug/aph"
fi

BIN_DIR="$INSTALL_DIR/bin"
mkdir -p "$BIN_DIR"
cp "$BUILT_BIN" "$BIN_DIR/aph"
chmod 755 "$BIN_DIR/aph"

# Sync runtime assets without touching audit.jsonl, state.toml, or ~/.claude/hooks/
for dir_name in policies rules hooks adapters docs; do
  if [ -d "$ROOT_DIR/$dir_name" ]; then
    mkdir -p "$INSTALL_DIR/$dir_name"
    cp -R "$ROOT_DIR/$dir_name/." "$INSTALL_DIR/$dir_name/"
  fi
done
mkdir -p "$INSTALL_DIR/assets"
for image in aph-logo.svg aph-banner.svg aph-architecture.svg aph-architecture.en.svg aph-architecture.fr.svg; do
  cp "$ROOT_DIR/assets/$image" "$INSTALL_DIR/assets/"
done
for file_name in LICENSE COMMERCIAL-LICENSE.md robots.txt TDM-RESERVATION.json; do
  if [ -f "$ROOT_DIR/$file_name" ]; then
    cp "$ROOT_DIR/$file_name" "$INSTALL_DIR/$file_name"
  fi
done

append_path_block() {
  local rc_file="$1"
  local bin_path="$2"
  local marker_start="# >>> APH (Agent Privacy Hooks) >>>"
  local marker_end="# <<< APH (Agent Privacy Hooks) <<<"
  local tmp_file="${rc_file}.aph.tmp.$$"

  if [ -f "$rc_file" ]; then
    awk -v s="$marker_start" -v e="$marker_end" '
      $0 == s { skip = 1; next }
      $0 == e { skip = 0; next }
      !skip { print }
    ' "$rc_file" > "$tmp_file"
  else
    : > "$tmp_file"
  fi

  {
    printf '%s\n' "$marker_start"
    printf 'export PATH="%s:$PATH"\n' "$bin_path"
    printf '%s\n' "$marker_end"
  } >> "$tmp_file"

  mv "$tmp_file" "$rc_file"
  echo "已更新 Shell PATH / Updated PATH block in: $rc_file"
}

if [ "$MODIFY_PATH" -eq 1 ]; then
  OS_NAME="$(uname -s 2>/dev/null || echo unknown)"
  UPDATED_ANY=0

  if [ "$OS_NAME" = "Darwin" ]; then
    touch "$HOME/.zshrc"
    append_path_block "$HOME/.zshrc" "$BIN_DIR"
    UPDATED_ANY=1
    for rc in "$HOME/.bash_profile" "$HOME/.bashrc" "$HOME/.profile"; do
      if [ -f "$rc" ]; then
        append_path_block "$rc" "$BIN_DIR"
      fi
    done
  else
    for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.profile"; do
      if [ -f "$rc" ]; then
        append_path_block "$rc" "$BIN_DIR"
        UPDATED_ANY=1
      fi
    done
    if [ "$UPDATED_ANY" -eq 0 ]; then
      append_path_block "$HOME/.profile" "$BIN_DIR"
    fi
  fi

  if [ -d "$HOME/.local/bin" ] && [ -w "$HOME/.local/bin" ]; then
    ln -sf "$BIN_DIR/aph" "$HOME/.local/bin/aph"
    echo "已创建软链接 / Created symlink: $HOME/.local/bin/aph -> $BIN_DIR/aph"
  fi
fi

echo ""
echo "正在仓库外目录验证全局命令 / Verifying installed aph from \$HOME..."
(
  cd "$HOME"
  "$BIN_DIR/aph" doctor
  echo ""
  "$BIN_DIR/aph" verify
)

echo ""
echo "安装完成 / Installation complete: $BIN_DIR/aph"
echo "新开终端即可随处运行 aph；当前终端可执行：export PATH=\"$BIN_DIR:\$PATH\"（或 source ~/.zshrc / ~/.bashrc）。"
echo "New terminals can run 'aph' anywhere. For this shell run: export PATH=\"$BIN_DIR:\$PATH\"."
echo "说明：原有的 ~/.claude/hooks/ 保持未改动；请参考 $INSTALL_DIR/adapters/ 按需接入各客户端。"
echo "Note: Existing ~/.claude/hooks/ files remain untouched. See $INSTALL_DIR/adapters/ to wire each agent."
