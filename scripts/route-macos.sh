#!/usr/bin/env bash
set -euo pipefail

# Manual split-default route helper for macOS utun interfaces.
# Usage:
#   sudo ./scripts/route-macos.sh add <tun_name> <server_ip> <orig_gateway>
#   sudo ./scripts/route-macos.sh del <tun_name> <server_ip> <orig_gateway>

OP="${1:-}"
TUN_NAME="${2:-}"
SERVER_IP="${3:-}"
ORIG_GW="${4:-}"

if [[ -z "$OP" || -z "$TUN_NAME" || -z "$SERVER_IP" || -z "$ORIG_GW" ]]; then
  echo "Usage: $0 <add|del> <tun_name> <server_ip> <orig_gateway>" >&2
  exit 1
fi

case "$OP" in
  add)
    route -n add -host "$SERVER_IP" "$ORIG_GW"
    route -n add -net 0.0.0.0/1 -interface "$TUN_NAME"
    route -n add -net 128.0.0.0/1 -interface "$TUN_NAME"
    ;;
  del|delete)
    route -n delete -net 0.0.0.0/1 -interface "$TUN_NAME" || true
    route -n delete -net 128.0.0.0/1 -interface "$TUN_NAME" || true
    route -n delete -host "$SERVER_IP" "$ORIG_GW" || true
    ;;
  *)
    echo "Unknown operation: $OP (expected add|del)" >&2
    exit 1
    ;;
esac
