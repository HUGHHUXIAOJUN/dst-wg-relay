#!/usr/bin/env bash
set -euo pipefail

# Bootstrap script for Ubuntu / Debian Linux relay servers.
# Usage: sudo ./setup-relay.sh [WG_PORT=51820] [WG_ADDR=10.66.0.1/16] [WG_IFACE=wg0]

WG_PORT="${1:-51820}"
WG_ADDR="${2:-10.66.0.1/16}"
WG_IFACE="${3:-wg0}"

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (sudo)." >&2
  exit 1
fi

apt-get update
apt-get install -y wireguard wireguard-tools nftables iproute2

install -m 0644 "$(dirname "$0")/sysctl.conf" /etc/sysctl.d/99-dst-wg-relay.conf
sysctl --system

mkdir -p /etc/wireguard
chmod 700 /etc/wireguard

if [[ ! -f /etc/wireguard/${WG_IFACE}.key ]]; then
  wg genkey | tee "/etc/wireguard/${WG_IFACE}.key" | wg pubkey > "/etc/wireguard/${WG_IFACE}.pub"
  chmod 600 "/etc/wireguard/${WG_IFACE}.key"
fi

PRIV_KEY=$(cat "/etc/wireguard/${WG_IFACE}.key")
PUB_KEY=$(cat "/etc/wireguard/${WG_IFACE}.pub")

cat > "/etc/wireguard/${WG_IFACE}.conf" <<EOF
[Interface]
PrivateKey = ${PRIV_KEY}
Address = ${WG_ADDR}
ListenPort = ${WG_PORT}
Table = off
EOF
chmod 600 "/etc/wireguard/${WG_IFACE}.conf"

systemctl enable --now "wg-quick@${WG_IFACE}"

echo "Relay WireGuard interface ${WG_IFACE} is up."
echo "Public Key: ${PUB_KEY}"
echo "Listen Port: ${WG_PORT}"
