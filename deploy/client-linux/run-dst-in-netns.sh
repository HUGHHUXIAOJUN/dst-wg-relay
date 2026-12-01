#!/usr/bin/env bash
set -euo pipefail

# Reference helper for Linux game hosts (including OCI ARM64 + Box64 setups) to run
# DST shards inside an isolated network namespace (`dstns`) routed through WireGuard
# without changing the host machine's default gateway or SSH access.
#
# Prerequisites: create wg-dst.conf with your allocated ClientWGIP and Node endpoint.

NS="dstns"
WG_IFACE="wg-dst"
CLIENT_IP_CIDR="${1:?Usage: $0 <client_wg_ip/16> <relay_dns_ip> <dst_start_cmd...>}"
DNS_IP="${2:?Missing relay DNS IP (e.g. 10.66.0.1)}"
shift 2

if ! ip netns list | grep -qw "$NS"; then
  ip netns add "$NS"
  ip -n "$NS" link set lo up
fi

mkdir -p "/etc/netns/${NS}"
echo "nameserver ${DNS_IP}" > "/etc/netns/${NS}/resolv.conf"

if ! ip -n "$NS" link show "$WG_IFACE" >/dev/null 2>&1; then
  ip link add "$WG_IFACE" type wireguard
  wg setconf "$WG_IFACE" "/etc/wireguard/${WG_IFACE}.conf"
  ip link set "$WG_IFACE" netns "$NS"
  ip -n "$NS" addr add "$CLIENT_IP_CIDR" dev "$WG_IFACE"
  ip -n "$NS" link set "$WG_IFACE" up
  ip -n "$NS" route replace default dev "$WG_IFACE"
fi

exec ip netns exec "$NS" "$@"
