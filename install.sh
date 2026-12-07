#!/usr/bin/env sh
set -eu

REPO="muratataturo/pocagentguard"
INSTALL_DIR="${AGENTGUARD_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${AGENTGUARD_VERSION:-latest}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

if [ "$VERSION" = "latest" ]; then
  TAG="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | grep '"tag_name":' | sed -E 's/.*"([^"]+)".*/\1/')"
else
  TAG="$VERSION"
fi

ASSET="agentguard_${TAG#v}_${OS}_${ARCH}.tar.gz"
URL="https://github.com/$REPO/releases/download/$TAG/$ASSET"
CHECKSUM_URL="https://github.com/$REPO/releases/download/$TAG/checksums.txt"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "Downloading AgentGuard $TAG ($OS/$ARCH)..."
curl -fsSL "$URL" -o "$TMPDIR/$ASSET"
curl -fsSL "$CHECKSUM_URL" -o "$TMPDIR/checksums.txt"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$TMPDIR" && grep "$ASSET" checksums.txt | sha256sum -c -)
elif command -v shasum >/dev/null 2>&1; then
  (cd "$TMPDIR" && grep "$ASSET" checksums.txt | shasum -a 256 -c -)
fi

mkdir -p "$INSTALL_DIR"
tar -xzf "$TMPDIR/$ASSET" -C "$TMPDIR"
install -m 0755 "$TMPDIR/agentguard" "$INSTALL_DIR/agentguard"

echo "Installed agentguard to $INSTALL_DIR/agentguard"
echo "Run 'agentguard init' to configure Claude Code / Codex / Antigravity."
