#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="${HOME}/.aph"
PROFILE="research"
MODIFY_PATH=1

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix)
      [ $# -ge 2 ] || { echo "错误 / Error: --prefix requires a path" >&2; exit 2; }
      INSTALL_DIR="$2"
      shift 2
      ;;
    --profile)
      [ $# -ge 2 ] || { echo "错误 / Error: --profile requires a name" >&2; exit 2; }
      PROFILE="$2"
      shift 2
      ;;
    --no-path)
      MODIFY_PATH=0
      shift
      ;;
    -h|--help)
      echo "用法 / Usage: $0 [--prefix <dir>] [--profile <name>] [--no-path]"
      exit 0
      ;;
    *)
      echo "未知参数 / Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

SRC_BIN=""
for cand in "$SCRIPT_DIR/bin/aph" "$SCRIPT_DIR/../bin/aph" "$SCRIPT_DIR/../target/release/aph"; do
  if [ -f "$cand" ]; then
    SRC_BIN="$cand"
    break
  fi
done
if [ -z "$SRC_BIN" ]; then
  echo "错误 / Error: 未找到预编译 aph 二进制 / Prebuilt aph binary not found near $SCRIPT_DIR" >&2
  exit 1
fi

if [ -d "$SCRIPT_DIR/policies" ]; then
  BUNDLE_ROOT="$SCRIPT_DIR"
elif [ -d "$SCRIPT_DIR/../policies" ]; then
  BUNDLE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
else
  echo "错误 / Error: 未找到 policies/ 资产目录 / policies/ not found near $SCRIPT_DIR" >&2
  exit 1
fi

echo "正在零编译一键部署 APH / Deploying prebuilt APH binary + configs..."
BIN_DIR="$INSTALL_DIR/bin"
mkdir -p "$BIN_DIR"
cp "$SRC_BIN" "$BIN_DIR/aph"
chmod 755 "$BIN_DIR/aph"

for dir_name in policies rules hooks adapters docs assets; do
  if [ -d "$BUNDLE_ROOT/$dir_name" ]; then
    mkdir -p "$INSTALL_DIR/$dir_name"
    cp -R "$BUNDLE_ROOT/$dir_name/." "$INSTALL_DIR/$dir_name/"
  fi
done

if [ -d "$INSTALL_DIR/hooks" ]; then
  find "$INSTALL_DIR/hooks" -type f -name "*.sh" -exec chmod 755 {} \;
fi

for doc in LICENSE COMMERCIAL-LICENSE.md NOTICE; do
  if [ -f "$BUNDLE_ROOT/$doc" ]; then
    cp "$BUNDLE_ROOT/$doc" "$INSTALL_DIR/$doc"
  fi
done

if [ ! -f "$INSTALL_DIR/state.toml" ] && [ -f "$INSTALL_DIR/policies/${PROFILE}.toml" ]; then
  printf '[general]\nactive_profile = "%s"\n' "$PROFILE" > "$INSTALL_DIR/state.toml"
fi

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
echo "正在仓库外目录验证全局命令 / Verifying deployed aph from \$HOME..."
(
  cd "$HOME"
  "$BIN_DIR/aph" doctor
  echo ""
  "$BIN_DIR/aph" verify
  echo ""
  "$BIN_DIR/aph" test --all
)

echo ""
echo "零编译部署完成 / Prebuilt deployment complete: $BIN_DIR/aph"
echo "新开终端即可随处运行 aph；原有 ~/.claude/hooks/、audit.jsonl 与 state.toml 均未被覆盖。"
