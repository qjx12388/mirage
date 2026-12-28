#!/usr/bin/env bash
set -euo pipefail

# Applies the native Mirage v2 outbound integration to a SagerNet/sing-box checkout.
# Tested against commit: ad93cbc1c4088f025dcc57842f66e76cb8c29085 (go 1.26.11)
#
# Usage:
#   ./apply.sh /path/to/sing-box [/path/to/mirage/sdk/go]

PINNED_COMMIT="ad93cbc1c4088f025dcc57842f66e76cb8c29085"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SINGBOX_DIR="${1:-}"
MIRAGE_SDK_DIR="${2:-}"

if [[ -z "$SINGBOX_DIR" || ! -f "$SINGBOX_DIR/go.mod" ]]; then
  echo "usage: $0 <path-to-sing-box> [path-to-mirage-sdk-go]" >&2
  exit 1
fi

SINGBOX_DIR="$(cd "$SINGBOX_DIR" && pwd)"

if [[ -d "$SINGBOX_DIR/.git" ]]; then
  ACTUAL_COMMIT="$(git -C "$SINGBOX_DIR" rev-parse HEAD)"
  if [[ "$ACTUAL_COMMIT" != "$PINNED_COMMIT" ]]; then
    echo "warning: sing-box is at $ACTUAL_COMMIT, patch was authored for $PINNED_COMMIT" >&2
  fi
fi

mkdir -p "$SINGBOX_DIR/option" "$SINGBOX_DIR/protocol/mirage"
cp "$SCRIPT_DIR/option/mirage.go" "$SINGBOX_DIR/option/mirage.go"
cp "$SCRIPT_DIR/protocol/mirage/outbound.go" "$SINGBOX_DIR/protocol/mirage/outbound.go"

if git -C "$SINGBOX_DIR" apply --reverse --check "$SCRIPT_DIR/patches/register.patch" >/dev/null 2>&1; then
  echo "register.patch already applied."
else
  git -C "$SINGBOX_DIR" apply --check "$SCRIPT_DIR/patches/register.patch"
  git -C "$SINGBOX_DIR" apply "$SCRIPT_DIR/patches/register.patch"
  echo "Applied register.patch."
fi

if [[ -n "$MIRAGE_SDK_DIR" ]]; then
  MIRAGE_SDK_DIR="$(cd "$MIRAGE_SDK_DIR" && pwd)"
  if [[ ! -f "$MIRAGE_SDK_DIR/go.mod" ]]; then
    echo "error: $MIRAGE_SDK_DIR/go.mod not found" >&2
    exit 1
  fi
  (
    cd "$SINGBOX_DIR"
    go mod edit \
      -require=github.com/mirage-protocol/mirage-go@v0.0.0 \
      -replace="github.com/mirage-protocol/mirage-go=$MIRAGE_SDK_DIR"
  )
  echo "Configured go.mod replace -> $MIRAGE_SDK_DIR"
fi

echo "Done. Next step inside $SINGBOX_DIR (GOTOOLCHAIN=auto if local Go < 1.26.11):"
echo "  GOTOOLCHAIN=auto go mod tidy"
echo "  GOTOOLCHAIN=auto go build -tags with_gvisor,with_tailscale ./cmd/sing-box"
