#!/usr/bin/env sh
set -eu

REPO_BASE="${ORBYN_COMPUTE_RELEASE_URL:-https://compute.orbyn.dev/releases}"
VERSION="${ORBYN_COMPUTE_VERSION:-latest}"
INSTALL_DIR="${ORBYN_COMPUTE_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$OS" in
  linux) PLATFORM="unknown-linux-gnu" ;;
  darwin) PLATFORM="apple-darwin" ;;
  *)
    echo "error: unsupported OS '$OS'" >&2
    exit 1
    ;;
esac

case "$ARCH" in
  x86_64|amd64) TARGET_ARCH="x86_64" ;;
  arm64|aarch64) TARGET_ARCH="aarch64" ;;
  *)
    echo "error: unsupported architecture '$ARCH'" >&2
    exit 1
    ;;
esac

TARGET="${TARGET_ARCH}-${PLATFORM}"
ARCHIVE="orbyn-compute-${TARGET}.tar.gz"
BASE_URL="${REPO_BASE}/${VERSION}"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

echo "Downloading ${ARCHIVE} and SHA256SUMS from ${BASE_URL}..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"

EXPECTED_SHA="$(awk -v file="$ARCHIVE" '$2 == file || $2 == ("*" file) { print $1; exit }' "${TMP_DIR}/SHA256SUMS")"
if [ -z "$EXPECTED_SHA" ]; then
  echo "error: checksum for ${ARCHIVE} not found in SHA256SUMS" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  echo "error: neither sha256sum nor shasum is installed" >&2
  exit 1
fi

if [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
  echo "error: SHA-256 mismatch for ${ARCHIVE} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})" >&2
  exit 1
fi

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
mkdir -p "$INSTALL_DIR"
install -m 0755 "${TMP_DIR}/orbyn-compute" "${INSTALL_DIR}/orbyn-compute"

# Initialize default role=client config if missing (never overwrites existing node-policy.toml).
"${INSTALL_DIR}/orbyn-compute" node init --role client --if-missing >/dev/null 2>&1 || true

echo "Installed orbyn-compute to ${INSTALL_DIR}/orbyn-compute (default role=client)."
echo "Next steps:"
echo "  1. Ensure ${INSTALL_DIR} is in your PATH."
echo "  2. Sign in: orbyn-compute login --email <you@example.com>"
echo "  3. (Optional) To share this machine as a compute node:"
echo "     orbyn-compute node init --role both --mode shared --cpu 4 --ram 8GiB"
echo "     orbyn-compute service install"
