#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Joe Fernandez
# Remove the VPN exit node, including a partly installed one. Run as root.
#   uninstall.sh [--purge]
# --purge also deletes /etc/vpnexit (the WireGuard key) and the node's state.
# Stands alone: it must work when lib.sh is missing.
set -euo pipefail

purge=0
case "${1:-}" in
  "") ;;
  --purge) purge=1 ;;
  *) echo "usage: $0 [--purge]" >&2; exit 2 ;;
esac
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }

for u in vpnexit-tailscaled vpnexit-wg vpnexit-net; do
  systemctl disable --now "$u.service" 2>/dev/null || true
done
# nothing is deleted from under a unit that would not stop
for u in vpnexit-tailscaled vpnexit-wg vpnexit-net; do
  state=$(systemctl is-active "$u.service" 2>/dev/null) || true
  case $state in
    active | activating | deactivating | reloading)
      echo "$u is still $state: nothing was deleted. See: journalctl -u $u" >&2
      exit 1
      ;;
  esac
done
# in case a unit or script is missing
nft delete table inet vpnexit 2>/dev/null || true
ip netns del vpnexit 2>/dev/null || true
ip link del vpnexit-host 2>/dev/null || true
ip link del vpnexit-wg0 2>/dev/null || true

# A leftover bind mount of /usr or /dev under these would be emptied by rm.
if awk '$2 ~ "^/(var/lib|var/cache|run)/vpnexit(/|$)" { found = 1 } END { exit !found }' /proc/self/mounts; then
  echo "something is still mounted under a vpnexit directory: stop it or reboot, then run this again" >&2
  exit 1
fi

for u in vpnexit-tailscaled vpnexit-wg vpnexit-net; do rm -f "/etc/systemd/system/$u.service"; done
systemctl daemon-reload
systemctl reset-failed 'vpnexit-*' 2>/dev/null || true
for c in net wg status import; do rm -f "/usr/local/sbin/vpnexit-$c"; done
rm -rf --one-file-system /var/lib/vpnexit/root /var/cache/vpnexit /run/vpnexit
rm -f /var/lib/vpnexit/tailscaled.env

if ((purge)); then
  rm -rf --one-file-system /etc/vpnexit /var/lib/vpnexit
  echo "removed, with the configs, the WireGuard key and the node's state."
  echo "Remove the machine in the Tailscale admin console too."
else
  echo "removed. Kept: /etc/vpnexit (configs and key) and /var/lib/vpnexit (node state)."
  echo "To delete those as well: /usr/local/lib/vpnexit/uninstall.sh --purge"
fi
echo "Not removed, if you added them: firewall rules for the interface vpnexit-host"
echo "(ufw: sudo ufw status numbered, then sudo ufw delete N), and the forwarding file"
echo "/etc/sysctl.d/99-vpnexit-forward.conf (check that nothing else needs forwarding first)."
if ((purge)); then
  rm -rf --one-file-system /usr/local/lib/vpnexit
else
  rm -f /usr/local/lib/vpnexit/{lib.sh,ns.nft,host.nft}
fi
