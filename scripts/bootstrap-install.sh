#!/usr/bin/env bash
set -euo pipefail

TAG="v0.2.0"
BUNDLE=""
PREFIX="${HOME}/.aph"
PROFILE="research"
NO_PATH=0

while [ $# -gt 0 ]; do
  case "$1" in
    --tag)
      [ $# -ge 2 ] || { echo "Error: --tag requires a value" >&2; exit 2; }
      TAG="$2"
      shift 2
      ;;
    --bundle)
      [ $# -ge 2 ] || { echo "Error: --bundle requires a file" >&2; exit 2; }
      BUNDLE="$2"
      shift 2
      ;;
    --prefix)
      [ $# -ge 2 ] || { echo "Error: --prefix requires a dir" >&2; exit 2; }
      PREFIX="$2"
      shift 2
      ;;
    --profile)
      [ $# -ge 2 ] || { echo "Error: --profile requires a name" >&2; exit 2; }
      PROFILE="$2"
      shift 2
      ;;
    --no-path)
      NO_PATH=1
      shift
      ;;
    -h|--help)
      echo "用法 / Usage: $0 [--tag v0.2.0] [--bundle file.tar.gz] [--prefix ~/.aph] [--profile research] [--no-path]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

UNAME_S="$(uname -s)"
case "$UNAME_S" in
  Linux*) OS_NAME="linux" ;;
  Darwin*) OS_NAME="darwin" ;;
  *) echo "Unsupported OS: $UNAME_S" >&2; exit 1 ;;
esac

UNAME_M="$(uname -m)"
case "$UNAME_M" in
  x86_64|amd64) ARCH_NAME="x86_64" ;;
  aarch64|arm64) ARCH_NAME="aarch64" ;;
  *) echo "Unsupported arch: $UNAME_M" >&2; exit 1 ;;
esac

WORK_TMP="$(mktemp -d)"
cleanup() { rm -rf "$WORK_TMP"; }
trap cleanup EXIT

sha256_verify() {
  local archive="$1"
  local sha_file="$2"
  local expected actual
  expected="$(awk '{print tolower($1); exit}' "$sha_file")"
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$archive" | awk '{print tolower($1)}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$archive" | awk '{print tolower($1)}')"
  else
    echo "警告 / Warning: 未找到 sha256sum 或 shasum，跳过校验" >&2
    return 0
  fi
  if [ "$actual" != "$expected" ]; then
    echo "SHA-256 校验失败 / Checksum mismatch: expected $expected, got $actual" >&2
    exit 1
  fi
  echo "SHA-256 校验通过 / Verified: $actual"
}

ARCHIVE="$BUNDLE"
if [ -z "$ARCHIVE" ]; then
  FILE_NAME="aph-${TAG}-${OS_NAME}-${ARCH_NAME}.tar.gz"
  BASE_URL="https://github.com/ZimaBlueAI/APH/releases/download/${TAG}"
  ARCHIVE="${WORK_TMP}/${FILE_NAME}"
  SHA_FILE="${WORK_TMP}/${FILE_NAME}.sha256"

  echo "正在下载发布包 / Downloading ${BASE_URL}/${FILE_NAME} ..."
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "${BASE_URL}/${FILE_NAME}" -o "$ARCHIVE"
    curl -fsSL "${BASE_URL}/${FILE_NAME}.sha256" -o "$SHA_FILE"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$ARCHIVE" "${BASE_URL}/${FILE_NAME}"
    wget -qO "$SHA_FILE" "${BASE_URL}/${FILE_NAME}.sha256"
  else
    echo "Error: curl or wget required" >&2
    exit 1
  fi
  sha256_verify "$ARCHIVE" "$SHA_FILE"
elif [ -f "${ARCHIVE}.sha256" ]; then
  sha256_verify "$ARCHIVE" "${ARCHIVE}.sha256"
fi

EXTRACT_DIR="${WORK_TMP}/extracted"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE" -C "$EXTRACT_DIR"

DEPLOY_SCRIPT="$(find "$EXTRACT_DIR" -maxdepth 2 -name deploy.sh -type f | head -n 1)"
if [ -z "$DEPLOY_SCRIPT" ]; then
  echo "Error: deploy.sh not found in archive" >&2
  exit 1
fi
chmod 755 "$DEPLOY_SCRIPT"

DEPLOY_ARGS=(--prefix "$PREFIX" --profile "$PROFILE")
if [ "$NO_PATH" -eq 1 ]; then
  DEPLOY_ARGS+=(--no-path)
fi
bash "$DEPLOY_SCRIPT" "${DEPLOY_ARGS[@]}"
