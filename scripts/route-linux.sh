#!/usr/bin/env bash
set -euo pipefail

# Manual split-default route helper for Linux TUN interfaces.
# Usage:
#   sudo ./scripts/route-linux.sh add <tun_name> <server_ip> <orig_gateway>
#   sudo ./scripts/route-linux.sh del <tun_name> <server_ip> <orig_gateway>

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
    ip route add "${SERVER_IP}/32" via "$ORIG_GW"
    ip route add 0.0.0.0/1 dev "$TUN_NAME"
    ip route add 128.0.0.0/1 dev "$TUN_NAME"
    ;;
  del|delete)
    ip route del 0.0.0.0/1 dev "$TUN_NAME" || true
    ip route del 128.0.0.0/1 dev "$TUN_NAME" || true
    ip route del "${SERVER_IP}/32" via "$ORIG_GW" || true
    ;;
  *)
    echo "Unknown operation: $OP (expected add|del)" >&2
    exit 1
    ;;
esac
