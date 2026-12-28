#!/usr/bin/env bash
set -euo pipefail

PINNED_COMMIT="af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

MIHOMO_DIR=""
MIRAGE_GO_DIR=""
RUN_TIDY=0

usage() {
  cat <<'EOF'
Usage: apply.sh <mihomo-dir> [--mirage-go-dir <path>] [--tidy]

Applies the Mirage v2 outbound integration to a MetaCubeX/mihomo (Meta branch)
checkout pinned around commit af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0.

Options:
  --mirage-go-dir <path>  Add a go.mod replace directive pointing
                          github.com/mirage-protocol/mirage-go to <path>.
  --tidy                  Run `go mod tidy` after updating go.mod.
EOF
}

if [[ $# -lt 1 ]]; then
  usage >&2
  exit 1
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --mirage-go-dir)
      MIRAGE_GO_DIR="$2"
      shift 2
      ;;
    --tidy)
      RUN_TIDY=1
      shift
      ;;
    -*)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
    *)
      if [[ -n "$MIHOMO_DIR" ]]; then
        echo "Unexpected positional argument: $1" >&2
        usage >&2
        exit 1
      fi
      MIHOMO_DIR="$1"
      shift
      ;;
  esac
done

if [[ ! -d "$MIHOMO_DIR" ]]; then
  echo "mihomo directory not found: $MIHOMO_DIR" >&2
  exit 1
fi

if [[ ! -f "$MIHOMO_DIR/go.mod" ]]; then
  echo "go.mod not found in $MIHOMO_DIR (ensure you cloned the Meta branch of MetaCubeX/mihomo)" >&2
  exit 1
fi

if command -v git >/dev/null 2>&1 && [[ -d "$MIHOMO_DIR/.git" ]]; then
  head_commit="$(git -C "$MIHOMO_DIR" rev-parse HEAD)"
  if [[ "$head_commit" != "$PINNED_COMMIT" ]]; then
    echo "warning: mihomo HEAD is $head_commit (patch generated against $PINNED_COMMIT)" >&2
  fi
fi

cp "$SCRIPT_DIR/outbound_mirage.go" "$MIHOMO_DIR/adapter/outbound/mirage.go"
cp "$SCRIPT_DIR/outbound_tailscale_peers.go" "$MIHOMO_DIR/adapter/outbound/tailscale_peers.go"
cp "$SCRIPT_DIR/provider_tailscale.go" "$MIHOMO_DIR/adapter/provider/tailscale.go"
cp "$SCRIPT_DIR/provider_tailscale_stub.go" "$MIHOMO_DIR/adapter/provider/tailscale_stub.go"
cp "$SCRIPT_DIR/route_tailscale.go" "$MIHOMO_DIR/hub/route/tailscale.go"

if git -C "$MIHOMO_DIR" apply --check "$SCRIPT_DIR/mihomo.patch" 2>/dev/null; then
  git -C "$MIHOMO_DIR" apply "$SCRIPT_DIR/mihomo.patch"
elif git -C "$MIHOMO_DIR" apply --reverse --check "$SCRIPT_DIR/mihomo.patch" 2>/dev/null; then
  echo "mihomo.patch already applied; skipping"
else
  echo "error: mihomo.patch does not apply cleanly to $MIHOMO_DIR" >&2
  exit 1
fi

pushd "$MIHOMO_DIR" >/dev/null
# github.com/mirage-protocol/mirage-go declares `go 1.24`, while upstream mihomo declares `go 1.20`.
go mod edit -go=1.24
if [[ -n "$MIRAGE_GO_DIR" ]]; then
  ABS_MIRAGE_GO_DIR="$(cd "$MIRAGE_GO_DIR" && pwd)"
  go mod edit -require=github.com/mirage-protocol/mirage-go@v0.0.0
  go mod edit -replace="github.com/mirage-protocol/mirage-go=$ABS_MIRAGE_GO_DIR"
else
  go mod edit -require=github.com/mirage-protocol/mirage-go@latest
fi
if [[ "$RUN_TIDY" -eq 1 ]]; then
  GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" go mod tidy
fi
popd >/dev/null

echo "Applied Mirage v2 integration to $MIHOMO_DIR"
