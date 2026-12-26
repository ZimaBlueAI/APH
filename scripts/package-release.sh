#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="${ROOT_DIR}/dist"
TARGET=""
SKIP_TESTS=0

while [ $# -gt 0 ]; do
  case "$1" in
    --target)
      [ $# -ge 2 ] || { echo "Error: --target requires a Rust target triple" >&2; exit 2; }
      TARGET="$2"
      shift 2
      ;;
    --out-dir)
      [ $# -ge 2 ] || { echo "Error: --out-dir requires a directory" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    --skip-tests)
      SKIP_TESTS=1
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--target <triple>] [--out-dir <dir>] [--skip-tests]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

VERSION="$(awk -F'"' '/^version *= *"/ {print $2; exit}' "$ROOT_DIR/Cargo.toml")"
[ -n "$VERSION" ] || { echo "Error: could not read version from Cargo.toml" >&2; exit 1; }

UNAME_S="$(uname -s)"
case "$UNAME_S" in
  Linux*) HOST_OS="linux" ;;
  Darwin*) HOST_OS="darwin" ;;
  *) echo "Unsupported OS: $UNAME_S" >&2; exit 1 ;;
esac

UNAME_M="$(uname -m)"
case "$UNAME_M" in
  x86_64|amd64) HOST_ARCH="x86_64" ;;
  aarch64|arm64) HOST_ARCH="aarch64" ;;
  *) echo "Unsupported arch: $UNAME_M" >&2; exit 1 ;;
esac

if [ -z "$TARGET" ]; then
  if [ "$HOST_OS" = "linux" ]; then
    if command -v rustup >/dev/null 2>&1 && rustup target list --installed 2>/dev/null | grep -qx "${HOST_ARCH}-unknown-linux-musl"; then
      TARGET="${HOST_ARCH}-unknown-linux-musl"
    else
      TARGET="${HOST_ARCH}-unknown-linux-gnu"
    fi
  else
    TARGET="${HOST_ARCH}-apple-darwin"
  fi
fi

case "$TARGET" in
  *-apple-darwin) PKG_OS="darwin" ;;
  *-linux-*) PKG_OS="linux" ;;
  *) PKG_OS="$HOST_OS" ;;
esac

case "$TARGET" in
  aarch64-*) PKG_ARCH="aarch64" ;;
  x86_64-*) PKG_ARCH="x86_64" ;;
  *) PKG_ARCH="$HOST_ARCH" ;;
esac

BUNDLE_NAME="aph-v${VERSION}-${PKG_OS}-${PKG_ARCH}"

TAR_PATH="${OUT_DIR}/${BUNDLE_NAME}.tar.gz"
SHA_PATH="${TAR_PATH}.sha256"

cd "$ROOT_DIR"

if [ "$SKIP_TESTS" -eq 0 ]; then
  echo "Running workspace unit tests..."
  cargo test --workspace
fi

echo "Building release binary for ${TARGET}..."
cargo build --release --target "$TARGET" --bin aph

BUILT_BIN="${ROOT_DIR}/target/${TARGET}/release/aph"
[ -f "$BUILT_BIN" ] || { echo "Error: missing built binary $BUILT_BIN" >&2; exit 1; }

mkdir -p "$OUT_DIR"
mkdir -p "$ROOT_DIR/target/package"
STAGE_ROOT="$(mktemp -d "$ROOT_DIR/target/package/aph.XXXXXXXX")"
STAGE_DIR="$STAGE_ROOT/$BUNDLE_NAME"
mkdir -p "$STAGE_DIR/bin"
cp "$BUILT_BIN" "$STAGE_DIR/bin/aph"
chmod 755 "$STAGE_DIR/bin/aph"

cp "$SCRIPT_DIR/deploy-binary.sh" "$STAGE_DIR/deploy.sh"
chmod 755 "$STAGE_DIR/deploy.sh"

for d in policies rules hooks adapters docs; do
  if [ -d "$ROOT_DIR/$d" ]; then
    cp -R "$ROOT_DIR/$d" "$STAGE_DIR/$d"
  fi
done
find "$STAGE_DIR/hooks" -type f -name "*.sh" -exec chmod 755 {} \; 2>/dev/null || true

mkdir -p "$STAGE_DIR/assets"
for image in aph-logo.svg aph-banner.svg aph-architecture.svg aph-architecture.en.svg aph-architecture.fr.svg; do
  cp "$ROOT_DIR/assets/$image" "$STAGE_DIR/assets/"
done
for f in LICENSE COMMERCIAL-LICENSE.md NOTICE README.md README.en.md README.fr.md CONTRIBUTING.md CITATION.cff robots.txt TDM-RESERVATION.json; do
  if [[ "$f" == README*.md ]]; then
    # Use the bundled SVGs when reading the package offline.
    sed -E 's|src="https://cdn\.jsdelivr\.net/gh/ZimaBlueAI/APH@[0-9a-f]{40}/assets/|src="assets/|g' "$ROOT_DIR/$f" > "$STAGE_DIR/$f"
  elif [ -f "$ROOT_DIR/$f" ]; then
    cp "$ROOT_DIR/$f" "$STAGE_DIR/$f"
  fi
done

if [ "$PKG_OS" = "$HOST_OS" ] && [ "$PKG_ARCH" = "$HOST_ARCH" ]; then
  echo "Running native bundle smoke test (bin/aph test --all)..."
  "$STAGE_DIR/bin/aph" test --all
  if command -v ldd >/dev/null 2>&1; then
    echo "Linkage check:"
    ldd "$STAGE_DIR/bin/aph" 2>&1 || true
  fi
fi

tar -C "$STAGE_ROOT" -czf "$TAR_PATH" "$BUNDLE_NAME"

if command -v sha256sum >/dev/null 2>&1; then
  HASH="$(sha256sum "$TAR_PATH" | awk '{print tolower($1)}')"
elif command -v shasum >/dev/null 2>&1; then
  HASH="$(shasum -a 256 "$TAR_PATH" | awk '{print tolower($1)}')"
else
  HASH="unavailable"
fi

if [ "$HASH" != "unavailable" ]; then
  printf '%s  %s.tar.gz\n' "$HASH" "$BUNDLE_NAME" > "$SHA_PATH"
fi

echo "Packaged bundle: $TAR_PATH"
echo "SHA-256 (${BUNDLE_NAME}.tar.gz): $HASH"
