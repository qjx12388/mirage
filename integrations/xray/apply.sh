#!/usr/bin/env bash
set -euo pipefail

# Applies the native Mirage v2 outbound integration to an Xray-core checkout.
# Tested against Xray-core commit cb0b20ee851d7fd68a903756b0c6ae3cd6486349 (v26.12.22).
#
# Usage:
#   ./apply.sh <path-to-xray-core> [path-to-mirage-sdk-go]
#
# If [path-to-mirage-sdk-go] is omitted, it defaults to ../../sdk/go relative to this script.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
XRAY_DIR="${1:-}"
MIRAGE_GO_DIR="${2:-$(cd "${SCRIPT_DIR}/../../sdk/go" && pwd)}"

if [[ -z "${XRAY_DIR}" || ! -f "${XRAY_DIR}/go.mod" ]]; then
  echo "Usage: $0 <path-to-xray-core> [path-to-mirage-sdk-go]" >&2
  exit 1
fi
if [[ ! -f "${MIRAGE_GO_DIR}/go.mod" ]]; then
  echo "error: mirage-go sdk/go/go.mod not found at ${MIRAGE_GO_DIR}" >&2
  exit 1
fi

XRAY_DIR="$(cd "${XRAY_DIR}" && pwd)"
MIRAGE_GO_DIR="$(cd "${MIRAGE_GO_DIR}" && pwd)"

mkdir -p "${XRAY_DIR}/proxy/mirage" "${XRAY_DIR}/proxy/tailscale" "${XRAY_DIR}/infra/conf"
cp "${SCRIPT_DIR}/proxy/mirage/config.proto" "${XRAY_DIR}/proxy/mirage/config.proto"
cp "${SCRIPT_DIR}/proxy/mirage/config.pb.go" "${XRAY_DIR}/proxy/mirage/config.pb.go"
cp "${SCRIPT_DIR}/proxy/mirage/client.go" "${XRAY_DIR}/proxy/mirage/client.go"
cp "${SCRIPT_DIR}/infra/conf/mirage.go" "${XRAY_DIR}/infra/conf/mirage.go"
cp "${SCRIPT_DIR}/proxy/tailscale/config.proto" "${XRAY_DIR}/proxy/tailscale/config.proto"
cp "${SCRIPT_DIR}/proxy/tailscale/config.pb.go" "${XRAY_DIR}/proxy/tailscale/config.pb.go"
cp "${SCRIPT_DIR}/proxy/tailscale/registry.go" "${XRAY_DIR}/proxy/tailscale/registry.go"
cp "${SCRIPT_DIR}/proxy/tailscale/client.go" "${XRAY_DIR}/proxy/tailscale/client.go"
cp "${SCRIPT_DIR}/proxy/tailscale/server.go" "${XRAY_DIR}/proxy/tailscale/server.go"
cp "${SCRIPT_DIR}/infra/conf/tailscale.go" "${XRAY_DIR}/infra/conf/tailscale.go"

PATCH="${SCRIPT_DIR}/patches/xray-core.patch"
if git -C "${XRAY_DIR}" apply --check "${PATCH}" 2>/dev/null; then
  git -C "${XRAY_DIR}" apply "${PATCH}"
elif git -C "${XRAY_DIR}" apply --reverse --check "${PATCH}" 2>/dev/null; then
  echo "note: xray-core.patch already applied"
else
  echo "error: xray-core.patch does not apply cleanly at ${XRAY_DIR}" >&2
  echo "Expected Xray-core v26.12.22 (cb0b20ee851d7fd68a903756b0c6ae3cd6486349) or equivalent core/creators.go and infra/conf/xray.go." >&2
  exit 1
fi

(
  cd "${XRAY_DIR}"
  go mod edit \
    -require=github.com/mirage-protocol/mirage-go@v0.0.0 \
    -replace="github.com/mirage-protocol/mirage-go=${MIRAGE_GO_DIR}" \
    -require=github.com/mirage-protocol/mirage-go/tailnet@v0.0.0 \
    -replace="github.com/mirage-protocol/mirage-go/tailnet=${MIRAGE_GO_DIR}/tailnet"
)

echo "Applied Mirage v2 + Tailscale integrations to ${XRAY_DIR} (replacing mirage-go => ${MIRAGE_GO_DIR}, tailnet => ${MIRAGE_GO_DIR}/tailnet)."
echo "Note: Xray-core v26.12.22 requires Go 1.27 (GOTOOLCHAIN=auto handles this from Go 1.26.x)."
echo "Next: cd \"${XRAY_DIR}\" && go mod tidy && go build -o xray ./main"
