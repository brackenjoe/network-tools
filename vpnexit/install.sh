#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Joe Fernandez
# Install the VPN exit node. Run as root from this directory. Idempotent. Every
# check runs before anything is written; configs that exist are kept; it does
# not log in, and it does not change your firewall or sysctls.
set -euo pipefail
umask 022
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$here/lib.sh"

UNITS=(vpnexit-net.service vpnexit-wg.service vpnexit-tailscaled.service)
CMDS=(vpnexit-net vpnexit-wg vpnexit-status vpnexit-import)
UNITDIR=/etc/systemd/system

check() {
  local f c
  [ "$(id -u)" = 0 ] || die "run as root"
  [ -d /run/systemd/system ] || die "systemd is not running here"
  for f in bin sbin lib; do
    [ "$(readlink -f "/$f")" = "/usr/$f" ] || die "/$f is not merged into /usr: not supported"
  done
  for c in wg nft ip ss jq nsenter flock tailscaled tailscale curl; do
    command -v "$c" >/dev/null || die "$c is missing (packages: wireguard-tools nftables iproute2 jq curl tailscale)"
  done
  [ -x /usr/sbin/tailscaled ] || die "no /usr/sbin/tailscaled: install Tailscale from its own package"
  for f in "${CMDS[@]}" "${UNITS[@]}" lib.sh ns.nft host.nft vpnexit.conf uninstall.sh; do
    [ -f "$here/$f" ] || die "missing $f"
  done
  [ "$(cat "$PROC_SYS/net/ipv4/ip_forward")" = 1 ] || die "IPv4 forwarding is off. It also lets this machine route for others on its
network, not only for vpnexit. To turn it on, then run this again:
  echo 'net.ipv4.ip_forward = 1' | sudo tee /etc/sysctl.d/99-vpnexit-forward.conf && sudo sysctl -p /etc/sysctl.d/99-vpnexit-forward.conf"

  if [ -f "$CONF" ]; then conf_load "$CONF"; else conf_load "$here/vpnexit.conf"; fi

  # ours listens inside the namespace, so anything seen here is another's
  local busy
  busy=$(ss -Huln "sport = :$PORT") || die "cannot list udp listeners"
  [ -z "$busy" ] || die "udp port $PORT is in use: set another PORT in vpnexit.conf"

  # not `< <(...)`: a failure there would pass as "no routes"
  local dst routes
  routes=$(other_routes -4) || die "cannot read the IPv4 routes"
  while read -r dst; do
    [ -z "$dst" ] || ! cidr_overlap "$NET4" "$dst" || die "NET4 $NET4 overlaps the route $dst: set another in vpnexit.conf"
  done <<<"$routes"
  if [ -e "$PROC_SYS/net/ipv6" ]; then
    routes=$(other_routes -6) || die "cannot read the IPv6 routes"
    while read -r dst; do
      [ -z "$dst" ] || ! cidr_overlap "$NET6" "$dst" || die "NET6 $NET6 overlaps the route $dst: set another in vpnexit.conf"
    done <<<"$routes"
  fi

  # first install: nothing of these names may exist yet
  if [ ! -f "$SHARE/lib.sh" ]; then
    [ ! -e "$RUN_NETNS/$NS" ] || die "a network namespace named $NS already exists"
    for c in "$VETH_HOST" "$WG_TMP"; do
      ! ip link show "$c" >/dev/null 2>&1 || die "an interface named $c already exists"
    done
    ! nft list table inet vpnexit >/dev/null 2>&1 || die "an nftables table inet vpnexit already exists"
    for f in "${UNITS[@]}"; do [ ! -e "$UNITDIR/$f" ] || die "$UNITDIR/$f already exists"; done
  fi

  nft -c -D "port=$PORT" -f "$here/ns.nft"
  nft -c -D "port=$PORT" -D "ns4=$NS4" -D "ns6=$NS6" -f "$here/host.nft"
}

# destinations of the host's routes, without the defaults and our own link. The
# /1 pairs are a VPN's way of writing a default.
other_routes() {
  ip -j "$1" route show table all |
    jq -r --arg me "$VETH_HOST" '.[] | select((.dev // "") != $me) | .dst
      | select(IN("default", "0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1") | not)'
}

# An accept in our table cannot override a drop in another: say what to add.
firewall_advice() {
  local rules drops legacy=""
  rules=$(nft -j list ruleset)
  drops=$(forward_drops <<<"$rules")
  if command -v iptables-legacy >/dev/null; then
    legacy=$(iptables-legacy -S FORWARD 2>/dev/null | grep -x -- '-P FORWARD DROP') || legacy=""
  fi
  [ -n "$drops$legacy" ] || return 0
  echo
  echo "Found firewall rules that can drop forwarded traffic. This script cannot tell"
  echo "whether yours already let the node through: check that they do, or the node"
  echo "will not reach Tailscale."
  if [ -n "$drops" ]; then printf 'Forward chains found (family table chain):\n%s\n' "$drops"; fi
  if [ -n "$legacy" ]; then echo "iptables-legacy: the FORWARD policy is DROP"; fi
  if is_ufw <<<"$rules"; then
    echo "ufw needs these (this script does not add them; see: sudo ufw status):"
    echo "  ufw route allow in on $VETH_HOST"
    echo "  ufw route allow out on $VETH_HOST proto udp to any port $PORT"
  else
    echo "Your firewall must allow (this script does not add it): forwarding of everything that"
    echo "comes in on $VETH_HOST, of udp port $PORT going out on $VETH_HOST,"
    echo "and of the replies to both. With Docker, these rules go in DOCKER-USER."
  fi
}

install_files() {
  local f
  install -d -m 700 "$ETC"
  [ -e "$CONF" ] || install -m 0644 "$here/vpnexit.conf" "$CONF"
  install -d -m 755 "$SHARE" "$VAR"
  install -m 0644 "$here/lib.sh" "$here/ns.nft" "$here/host.nft" "$SHARE/"
  install -m 0755 "$here/uninstall.sh" "$SHARE/"
  for f in "${CMDS[@]}"; do install -m 0755 "$here/$f" "/usr/local/sbin/$f"; done
  for f in "${UNITS[@]}"; do install -m 0644 "$here/$f" "$UNITDIR/$f"; done
}

main() {
  check
  install_files
  systemctl daemon-reload
  systemctl enable "${UNITS[@]}"
  systemctl restart vpnexit-net.service
  if [ -e "$WGCONF" ]; then
    systemctl restart vpnexit-wg.service || echo "the tunnel did not start: journalctl -u vpnexit-wg" >&2
  fi
  systemctl restart vpnexit-tailscaled.service

  firewall_advice
  echo
  echo "installed."
  host6_ok || echo "IPv6 forwarding is off on this host: the node's own traffic goes by IPv4 only."
  [ -e "$WGCONF" ] || echo "Next, give it your VPN's WireGuard file:  sudo vpnexit-import FILE.conf"
  echo "Then, on first install, log the node in:"
  echo "  sudo tailscale --socket=$SOCK up --advertise-exit-node --accept-dns=false --hostname=$(hostname)-vpnexit"
  echo "and approve it as an exit node in the admin console. Check with: sudo vpnexit-status"
  echo "To remove: sudo $SHARE/uninstall.sh"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
