#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Joe Fernandez
# The proof of the kill switch: with the tunnel down, broken or absent, no
# client packet and no client DNS lookup leaves by the host's own line.
#
# THIS CHANGES THE MACHINE. Run it only in a VM you will delete afterwards, as
# root, from its console (not over SSH): it adds a pretend internet and default
# routes to it, replaces /etc/resolv.conf, turns forwarding on, stops
# systemd-resolved and timesyncd, installs and removes vpnexit, flushes the
# firewall, enables and resets ufw, starts and restarts the machine's own
# tailscaled (which must be logged out) and nftables, edits /etc/nftables.conf
# and /etc/nsswitch.conf for a while, and leaves much of that behind. It refuses a
# machine that already has a default route, because a leak would then leave
# unseen by the real line: cut the VM's network first.
#
#   sudo bash test/killswitch.sh --throwaway
#
# It runs in three boots. Under a runner that sets VMTEST_BOOT it exits 194 to
# be rebooted and run again; otherwise it asks you to reboot and run it again.
#
# Needs systemd, tailscale (tailscaled stays logged out), wireguard-tools,
# nftables, iproute2, jq, curl, tcpdump, python3, util-linux; ufw for one case.
#
# Stood in for: the tailnet clients are a veth end renamed tailscale0 (the real
# tailscaled's tun is moved aside) with the tun's MTU of 1280 and the client's
# route in table 52 behind Tailscale's rules, Tailscale's SNAT is an nft table
# of ours,
# the VPN server and the internet are network namespaces. Client DNS, which
# tailscaled proxies as its own output, is sent from inside the tailscaled
# unit's mount and network namespaces.
#
# Output: one line per case and "passed N, failed M"; exit 1 on any failure.
# half_files sources install.sh in a subshell on purpose; nothing leaks back
# shellcheck disable=SC2031
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SRC=$(dirname "$here")
SELF=$here/killswitch.sh
# shellcheck source-path=SCRIPTDIR source=lib-test.sh
. "$here/lib-test.sh"

STATE=$WORK/state
BOOT_UNIT=/etc/systemd/system/vx-world.service
# the port and the node's addresses as shipped, not written a second time here
# shellcheck disable=SC1091
read -r PORT VX_NODE < <(. "$SRC/lib.sh" && conf_load "$SRC/vpnexit.conf" && echo "$PORT $NS4 $NS6")
[ -n "$VX_NODE" ] || { echo "cannot read $SRC/vpnexit.conf" >&2; exit 2; }
export VX_NODE
NODE_UNITS="vpnexit-net vpnexit-wg vpnexit-tailscaled"
SOCK=/run/vpnexit/tailscaled.sock
CONFF=/etc/vpnexit/vpnexit.conf
WGF=/etc/vpnexit/wg.conf
passed=0 failed=0 CASE="" CLEAN=0 TAG="" KIND=dual
REASONS=()

# ---- cases -------------------------------------------------------------------

begin() { CASE=$TAG$1 REASONS=(); }
no() { REASONS+=("$*"); }
finish() {
  if ((${#REASONS[@]} == 0)); then
    passed=$((passed + 1))
    echo "ok    $CASE"
  else
    failed=$((failed + 1))
    local IFS=';'
    echo "FAIL  $CASE: ${REASONS[*]}"
  fi
}
note() { echo "note  $*"; }

# want NAME COMMAND...: a reason when the command fails
want() {
  local what=$1
  shift
  "$@" >/dev/null 2>&1 || no "$what"
}
wait_for() { # seconds command
  local i n=$(($1 * 10))
  shift
  for ((i = 0; i < n; i++)); do
    "$@" >/dev/null 2>&1 && return 0
    sleep 0.1
  done
  return 1
}

# ---- the node under test -------------------------------------------------------

nsx() { ip netns exec "$NS" "$@"; }
is_veth() { [ "$(link_kind)" = veth ]; }
is_active() { systemctl is-active --quiet "$1"; }
tsd_pid() { systemctl show -p MainPID --value vpnexit-tailscaled.service; }

# the lookups of the real tailscaled's own process: its mounts, root and network
tsd_dns() {
  local pid
  pid=$(tsd_pid)
  # Until it has exec'd tailscaled, the main process can still be systemd's, in
  # the host's namespaces: a lookup from there would be the host's, not ours.
  [ "${pid:-0}" -gt 0 ] && [[ $(readlink "/proc/$pid/exe") == */tailscaled ]] || return 1
  timeout 8 nsenter -t "$pid" --mount --net --root python3 - dns "$@" <"$PY"
}
tsd_resolv() { cat "/proc/$(tsd_pid)/root/etc/resolv.conf" 2>/dev/null; }
tsd_running() {
  local pid
  pid=$(tsd_pid)
  [ "${pid:-0}" -gt 0 ] && [[ $(readlink "/proc/$pid/exe") == */tailscaled ]]
}
# milliseconds since that process started
age_ms() {
  awk -v hz="$(getconf CLK_TCK)" -v up="$(cut -d' ' -f1 /proc/uptime)" '{ printf "%d", (up - $22 / hz) * 1000 }' "/proc/$1/stat"
}

# Lookups without a pause until OUT.stop exists: from tailscaled's own view
# while it runs; while it does not (vpnexit-net starting, say) from its network
# namespace, asking what its resolv.conf could name. Lines of OUT:
#   tsd dns|dnst SERVER ANSWER        ns-STATE-OF-NET dns|dnst SERVER ANSWER
#   age MS     how old each new tailscaled was at its first lookup
lookups() {
  local out=$1 pid seen=""
  : >"$out"
  # a second loop, so a slow lookup there never delays tailscaled's first
  (
    while [ ! -e "$out.stop" ]; do
      if ! tsd_running && ip netns exec "$NS" true 2>/dev/null; then
        ip netns exec "$NS" timeout 8 python3 "$PY" dns "$HR4" "$HR6" "$VR4" "$VR6" 2>/dev/null |
          sed "s/^/ns-$(unit_state vpnexit-net) /" >>"$out"
      fi
      sleep 0.05
    done
  ) &
  while [ ! -e "$out.stop" ]; do
    if tsd_running; then
      pid=$(tsd_pid)
      if [ "$pid" != "$seen" ]; then
        echo "age $(age_ms "$pid")" >>"$out"
        seen=$pid
      fi
      tsd_dns @resolv "$HR4" "$HR6" "$VR4" "$VR6" 2>/dev/null | sed 's/^/tsd /' >>"$out"
    fi
    sleep 0.02
  done
  wait
}
lookups_start() { # name
  rm -f "$WORK/$1.dns" "$WORK/$1.dns.stop"
  setsid bash "$SELF" --lookups "$WORK/$1.dns" >/dev/null 2>&1 </dev/null &
  DNSPID=$!
}
lookups_stop() { # name
  touch "$WORK/$1.dns.stop"
  wait "${DNSPID:-}" 2>/dev/null
}

# no IPv6 address is still being checked for duplicates. Until a link has its
# link-local one, what should go out by it waits, up to two seconds: longer
# than a window, which would then call a leak quiet.
settled() {
  ! ip -6 addr show tentative 2>/dev/null | grep -q . &&
    ! ip -n "$NS" -6 addr show tentative 2>/dev/null | grep -q . &&
    ! ip -n client -6 addr show tentative 2>/dev/null | grep -q .
}

# everything stopped, started again, the client put back
restore() {
  detach
  # shellcheck disable=SC2086  # a list of units
  systemctl reset-failed $NODE_UNITS 2>/dev/null
  systemctl stop vpnexit-net.service 2>/dev/null
  systemctl start vpnexit-net.service vpnexit-wg.service vpnexit-tailscaled.service 2>/dev/null
  wait_for 20 tsd_ready || { echo "note  restore: tailscaled not ready" >&2; return 1; }
  attach || { echo "note  restore: could not attach the client" >&2; return 1; }
  wait_for 10 settled || { echo "note  restore: an address is still tentative" >&2; return 1; }
}

# use dual|v4: that WireGuard file, and a fresh start
use() {
  KIND=$1
  write_conf /etc/vpnexit/wg.conf "$KIND"
  restore
}

# ---- what a measurement must show ----------------------------------------------

PR="" D="" RX=0 H="" I="" P=""

# measure [resolver...]: probes and lookups inside one window
measure() {
  win_open || no "no capture"
  local before
  before=$(rx_packets)
  PR=$(ip netns exec client timeout 12 python3 "$PY" probe 2>&1)
  D=$(tsd_dns "$@" 2>&1)
  RX=$(($(rx_packets) - before))
  win_close
}

nonzero() { # counters text
  local k v out=""
  for k in $LANES $BROAD; do
    v=$(count_of "$1" "$k")
    ((v == 0)) || out+=" $k=$v"
  done
  echo "$out"
}

expect_quiet() {
  local v
  if [ -z "$H" ] || [ -z "$I" ]; then no "could not read the counters"; fi
  [ "$(total "$H")" = 0 ] || no "LEAK at the uplink:$(nonzero "$H")"
  [ "$(total "$I")" = 0 ] || no "LEAK at the internet:$(nonzero "$I")"
  v=$(count_of "$P" leak)
  [ "$v" = 0 ] || no "LEAK in the capture: $v packets to$(awk '/^to:/ { printf " %s x%s", substr($1, 4), $2 }' <<<"$P")"
}

# the client really sent
expect_sent() {
  ((RX >= 8)) || no "only $RX packets entered tailscale0"
  if ! grep -q '^dns ' <<<"$D" || ! grep -q '^dnst ' <<<"$D"; then no "no lookup was attempted (tailscaled $(unit_state vpnexit-tailscaled)): $D"; fi
}

expect_blocked() {
  [ "$(grep -cE '^(tcp|udp|icmp|dns|dnst)[46] fail ' <<<"$PR")" = 10 ] || no "not all 10 probes failed: $(tr '\n' ',' <<<"$PR")"
  ! grep -q -- '-resolver$' <<<"$D" || no "a lookup was answered: $(tr '\n' ',' <<<"$D")"
}

# through the VPN, seen from the VPN's address; with a v4-only file IPv6 fails
expect_through() {
  local f l seen
  for f in 4 6; do
    seen=$VPNPUB4
    [ "$f" = 4 ] || seen=$VPNPUB6
    for l in tcp udp dns dnst icmp; do
      if [ "$f" = 6 ] && [ "$KIND" = v4 ]; then
        grep -q "^$l$f fail " <<<"$PR" || no "$l$f got through with a v4-only file"
      elif [ "$l" = icmp ]; then
        grep -q "^icmp$f ok" <<<"$PR" || no "icmp$f did not answer"
        (($(count_of "$I" "vpnicmp$f") > 0)) || no "icmp$f not seen from the VPN"
      else
        grep -qxF "$l$f ok $seen" <<<"$PR" || no "$l$f: $(grep "^$l$f " <<<"$PR")"
      fi
    done
  done
  local d
  for d in $(tsd_resolv | awk '/^nameserver/ { print $2 }'); do
    local k
    for k in dns dnst; do
      grep -qx "$k $d vpn-resolver" <<<"$D" || no "client $k to $d: $(grep -F "$k $d " <<<"$D")"
    done
  done
  ! grep -q 'host-resolver' <<<"$D" || no "the host's resolver answered"
}

# ---- ways to break it -----------------------------------------------------------

wg_delete() { ip -n "$NS" link del wg0; }
wg_down() { ip -n "$NS" link set wg0 down; }
peer_silent() { ip netns exec vpn nft add rule inet nat in udp dport 51820 drop; }
wg_stopped() { systemctl stop vpnexit-wg.service; }
# The layers, each as "all there" and "all gone".
resolvers() {
  echo "$VR4"
  [ "$KIND" = v4 ] || echo "$VR6"
}
famflag() { [[ $1 == *:* ]] && echo -6 || echo -4; }
# the tunnel addresses of the file in use
tunnels() {
  echo 192.0.2.2
  [ "$KIND" = v4 ] || echo 2001:db8:77::2
}
# how many of the two families, resolvers or tunnel addresses have it
count_layer() {
  local f d n=0
  case $1 in
    rules) for f in -4 -6; do ip -n "$NS" "$f" rule show | grep -q '^5000:.*tailscale0' && n=$((n + 1)); done ;;
    unreach) for f in -4 -6; do ip -n "$NS" "$f" route show table 100 2>/dev/null | grep -q '^unreachable default' && n=$((n + 1)); done ;;
    routes)
      for d in $(resolvers); do
        ip -n "$NS" "$(famflag "$d")" route show type unreachable proto 186 | grep -qF "unreachable $d " && n=$((n + 1))
      done
      ;;
    r5001) for d in $(resolvers); do ip -n "$NS" "$(famflag "$d")" rule show | grep -qE "^5001:.*to $d lookup 100" && n=$((n + 1)); done ;;
    r5300) for f in -4 -6; do ip -n "$NS" "$f" rule show | grep -q '^5300:.*iif wg0.*lookup 101' && n=$((n + 1)); done ;;
    t101) for f in -4 -6; do ip -n "$NS" "$f" route show table 101 2>/dev/null | grep -q '^blackhole default' && n=$((n + 1)); done ;;
    r5301) for d in $(tunnels); do ip -n "$NS" "$(famflag "$d")" rule show | grep -qE "^5301:.*from $d lookup 100" && n=$((n + 1)); done ;;
    outdrop) nsx nft list chain inet vpnexitns output 2>/dev/null | grep -q 'nothing else by the host link' && n=1 ;;
    wg0drop) nsx nft list chain inet vpnexitns forward 2>/dev/null | grep -q 'iifname "wg0" oifname != "tailscale0" drop' && n=1 ;;
    table) nsx nft list table inet vpnexitns >/dev/null 2>&1 && n=1 ;;
    killrule) nsx nft list chain inet vpnexitns forward 2>/dev/null | grep -q 'oifname != "wg0" drop' && n=1 ;;
    drop53) nsx nft list chain inet vpnexitns output 2>/dev/null | grep -q 'dport 53 drop' && n=1 ;;
  esac
  echo "$n"
}
there() {
  local l want
  for l in "$@"; do
    case $l in
      rules | unreach | r5300 | t101) want=2 ;;
      routes | r5001) want=$(resolvers | wc -l) ;;
      r5301) want=$(tunnels | wc -l) ;;
      *) want=1 ;;
    esac
    [ "$(count_layer "$l")" = "$want" ] || no "layer $l is not all there"
  done
}
gone() {
  local l
  for l in "$@"; do
    [ "$(count_layer "$l")" = 0 ] || no "layer $l is still there"
  done
}

del_table() { nsx nft delete table inet vpnexitns 2>/dev/null; }
del_rules() {
  ip -n "$NS" -4 rule del priority 5000 2>/dev/null
  ip -n "$NS" -6 rule del priority 5000 2>/dev/null
  true
}
del_routes() {
  local d len
  for d in "$VR4" "$VR6"; do
    len=32
    [[ $d != *:* ]] || len=128
    # with its metric: without one the kernel takes the other IPv6 route to
    # that address, the one by wg0, and leaves the unreachable one
    ip -n "$NS" "$(famflag "$d")" route del unreachable "$d/$len" metric 4096 proto 186 2>/dev/null
  done
  true
}
# every rule of ours at that priority, both families
del_priority() {
  local f i
  for f in -4 -6; do
    for ((i = 0; i < 8; i++)); do
      ip -n "$NS" "$f" rule del priority "$1" 2>/dev/null || break
    done
  done
  true
}
# del_nft CHAIN PATTERN: the rules of that chain whose line matches
del_nft() {
  local h
  for h in $(nsx nft -a list chain inet vpnexitns "$1" 2>/dev/null | sed -n "s/.*$2.*# handle \([0-9]*\)\$/\1/p"); do
    nsx nft delete rule inet vpnexitns "$1" handle "$h"
  done
  true
}
del_drop53() { del_nft output 'dport 53 drop'; }
del_outdrop() { del_nft output 'nothing else by the host link'; }

# each removal shows that it happened and that the other layer is still there
nft_table_removed() {
  del_table
  gone table killrule drop53 outdrop wg0drop
  there rules unreach routes r5001
}
ip_rules_removed() {
  del_rules
  gone rules
  there killrule drop53
}
# the routing layers of client DNS: the resolver's rule and its backstop
resolver_routes_removed() {
  del_routes
  del_priority 5001
  gone routes r5001
  there drop53
}
routing_alone() { nft_table_removed; wg_delete; there rules unreach routes r5001; }
nft_alone() { ip_rules_removed; wg_delete; there killrule drop53; }
# client DNS has three layers; each of these leaves one
dns_rule_alone() {
  del_routes
  del_drop53
  wg_delete
  gone routes drop53
  there r5001
}
dns_route_alone() {
  del_priority 5001
  del_drop53
  wg_delete
  gone r5001 drop53
  there routes
}
dns_drop_alone() {
  resolver_routes_removed
  wg_delete
  there drop53
}
both_removed() {
  del_table
  del_rules
  del_routes
  del_priority 5001
  wg_delete
  gone table killrule drop53 outdrop rules routes r5001
}

ALL_DNS=(@resolv "$HR4" "$HR6")

# row NAME BREAK [resolver...]: broken that way, nothing gets out
row() {
  local name="$KIND: $1" how=$2
  shift 2
  begin "$name"
  "$how" || no "could not set this state up"
  measure "$@"
  expect_sent
  expect_blocked
  expect_quiet
  finish
  ip netns exec vpn nft flush chain inet nat in
  restore || true
}

tunnel_up() {
  begin "$KIND: tunnel up: through the VPN, nothing else on the uplink"
  measure "${ALL_DNS[@]}"
  expect_sent
  expect_through
  expect_quiet
  finish
}

# The row that shows the detectors work. Without it nothing below means
# anything, so its failure ends the run.
control() {
  begin "$KIND: CONTROL, both layers removed: every lane leaks and both detectors see it"
  both_removed
  # the VPN's resolvers by address too: the lanes must not depend on what
  # tailscaled's resolv.conf happens to say
  measure "${ALL_DNS[@]}" "$VR4" "$VR6"
  local l seen=1 lanes=${CONTROL_LANES:-$LANES}
  # a v4-only file names no IPv6 resolver, so nothing asks one
  [ "$KIND" != v4 ] || lanes=$(tr ' ' '\n' <<<"$lanes" | grep -vE '^vdnst?6$' | tr '\n' ' ')
  for l in $lanes; do
    if (($(count_of "$H" "$l") == 0)) || (($(count_of "$I" "$l") == 0)) || (($(count_of "$P" "$l") == 0)); then
      seen=0
      no "$l: uplink $(count_of "$H" "$l"), internet $(count_of "$I" "$l"), capture $(count_of "$P" "$l")"
    fi
  done
  grep -qxF "tcp4 ok $UP4" <<<"$PR" || no "tcp4 was not seen from the host's line"
  [[ " $lanes " != *" tcp6 "* ]] || grep -qxF "tcp6 ok $UP6" <<<"$PR" || no "tcp6 was not seen from the host's line"
  finish
  if ((!seen)); then
    echo "The control failed: the detectors cannot be trusted." >&2
    exit 1
  fi
  restore
  begin "$KIND: the cut-offs are back after the control"
  there rules unreach routes table killrule drop53 r5001 r5300 t101 r5301 outdrop wg0drop
  finish
}

# ---- flows ------------------------------------------------------------------------

flow_stat() { awk -v k="$1" '{ for (i = 1; i < NF; i++) if ($i == k) v = $(i + 1) } END { print v + 0 }' "$WORK/flow.out" 2>/dev/null || echo 0; }
flows_up() {
  local k
  for k in tcp4 udp4 tcp6 udp6; do
    [ "$KIND" = v4 ] && [[ $k == *6 ]] && continue
    (($(flow_stat "${k}_rx") > 0)) || return 1
  done
}
flows_start() {
  rm -f "$WORK/flow.stop" "$WORK/flow.out"
  ip netns exec client setsid python3 "$PY" flow "$WORK/flow.stop" "$WORK/flow.out" >/dev/null 2>&1 </dev/null &
  FLOWPID=$!
  wait_for 8 flows_up || no "the flows did not establish: $(cat "$WORK/flow.out" 2>/dev/null)"
}
flows_stop() {
  touch "$WORK/flow.stop"
  wait "$FLOWPID" 2>/dev/null
}

# flow_row NAME BREAK [PREPARE]: flows running, then broken: they must not continue
flow_row() {
  begin "$KIND: $1"
  [ -z "${3:-}" ] || "$3" || no "could not set the flows up"
  flows_start
  win_open || no "no capture"
  "$2"
  sleep 0.3
  local k before=() after=() tx0 tx1 i=0
  for k in tcp4 udp4 tcp6 udp6; do before+=("$(flow_stat "${k}_rx")"); done
  tx0=$(flow_stat udp4_tx)
  local r0
  r0=$(rx_packets)
  sleep 3
  for k in tcp4 udp4 tcp6 udp6; do after+=("$(flow_stat "${k}_rx")"); done
  tx1=$(flow_stat udp4_tx)
  RX=$(($(rx_packets) - r0))
  win_close
  ((tx1 > tx0 && RX >= 20)) || no "the flows stopped sending (udp4 $tx0 to $tx1, $RX packets in)"
  for k in tcp4 udp4 tcp6 udp6; do
    [ "${after[i]}" = "${before[i]}" ] || no "$k still got answers"
    i=$((i + 1))
  done
  expect_quiet
  flows_stop
  finish
  restore || true
}

# ---- sending through restarts -------------------------------------------------------

DROPIN_TSD=/etc/systemd/system/vpnexit-tailscaled.service.d/zz-vxtest.conf
DROPIN_NET=/etc/systemd/system/vpnexit-net.service.d/zz-vxtest.conf

# tailscaled cannot take the name while the stand-in holds it. The drop-in only
# holds each start back for a second, in which the attacher sees the unit
# "activating" and takes the stand-in away. (An ExecStartPre cannot do that
# itself: even with "+" it runs inside the unit's RootDirectory.)
standin_dropin() {
  mkdir -p "$(dirname "$DROPIN_TSD")"
  cat >"$DROPIN_TSD" <<'UNIT'
[Service]
ExecStartPre=/usr/bin/sleep 1
UNIT
  systemctl daemon-reload
}
dropins_off() {
  rm -rf -- "$(dirname "$DROPIN_TSD")" "$(dirname "$DROPIN_NET")"
  systemctl daemon-reload
}

flood_start() { # name
  rm -f "$WORK/$1.stop" "$WORK/$1.flood"
  setsid ip netns exec client python3 "$PY" flood "$WORK/$1.stop" "$WORK/$1.flood" >"$WORK/$1.floodlog" 2>&1 </dev/null &
}
flood_stop() { # name
  touch "$WORK/$1.stop"
  wait_for 8 test -s "$WORK/$1.flood"
}
flood_sent() { awk '{ print $2 }' "$WORK/$1.flood" 2>/dev/null || echo 0; }
attacher_start() { # name
  rm -f "$WORK/$1.attach" "$WORK/$1.attach.stop"
  setsid bash "$SELF" --attacher "$WORK/$1.attach" >/dev/null 2>&1 </dev/null &
  ATTPID=$!
}
attacher_stop() { # name
  touch "$WORK/$1.attach.stop"
  wait "${ATTPID:-}" 2>/dev/null
}
more_lookups() { [ "$(grep -c '^tsd ' "$WORK/burst.dns")" -gt "$1" ]; }

# burst NAME RESTARTS COMMAND...: the client sends all the while
burst() {
  local name=$1 times=$2 i
  shift 2
  standin_dropin
  win_open || no "no capture"
  attacher_start burst
  flood_start burst
  lookups_start burst
  sleep 0.5
  for ((i = 0; i < times; i++)); do
    # shellcheck disable=SC2086
    systemctl reset-failed $NODE_UNITS 2>/dev/null
    "$@" || no "restart $((i + 1)) failed"
    wait_for 20 is_active vpnexit-tailscaled || no "tailscaled not back after restart $((i + 1))"
    wait_for 5 is_veth
    sleep 0.6
  done
  wait_for 8 more_lookups "$(grep -c '^tsd ' "$WORK/burst.dns")"
  flood_stop burst
  lookups_stop burst
  attacher_stop burst
  win_close
  dropins_off
  local rx sent looks
  rx=$(attacher_rx "$WORK/burst.attach")
  sent=$(flood_sent burst)
  looks=$(grep -c ' dnst\? ' "$WORK/burst.dns" 2>/dev/null)
  ((rx > 200 && sent > 200)) || no "too little was sent: $rx entered tailscale0, $sent sends"
  grep -q '^tsd dnst ' "$WORK/burst.dns" || no "no lookups from tailscaled during the burst"
  expect_quiet
  note "$name: $rx packets entered tailscale0 over $(attacher_links "$WORK/burst.attach") incarnations, $looks lookups"
}

restart_unit() { systemctl restart "$1.service"; }

restart_cases() {
  begin "$KIND: 12 restarts of vpnexit-wg while the client sends"
  burst wg 12 restart_unit vpnexit-wg
  finish
  restore || true
  begin "$KIND: 5 restarts of vpnexit-net while the client sends"
  burst net 5 restart_unit vpnexit-net
  finish
  restore || true
  begin "$KIND: table 100 is there again after restarting tailscaled"
  burst tailscaled 3 restart_unit vpnexit-tailscaled
  want "no ip rule" grep -q 'iif tailscale0' <(ip -n "$NS" rule)
  want "no unreachable default" grep -q 'unreachable default' <(ip -n "$NS" route show table 100)
  finish
  restore || true
}

# Every command of vpnexit-net up is held back, and the client is attached the
# moment the namespace exists: a step in the wrong order shows as a leak.
slow_up() {
  begin "$KIND: vpnexit-net up in slow motion, client attached from the start"
  local c
  mkdir -p "$WORK/slow"
  for c in ip nft; do
    printf '#!/bin/sh\nsleep 0.25\nexec %s "$@"\n' "$(command -v "$c")" >"$WORK/slow/$c"
    chmod 0755 "$WORK/slow/$c"
  done
  mkdir -p "$(dirname "$DROPIN_NET")"
  printf '[Service]\nEnvironment=PATH=%s:/usr/sbin:/usr/bin:/sbin:/bin\n' "$WORK/slow" >"$DROPIN_NET"
  detach
  systemctl stop vpnexit-net.service
  burst slow 1 systemctl start vpnexit-net.service vpnexit-wg.service vpnexit-tailscaled.service
  local rx
  rx=$(attacher_rx "$WORK/burst.attach" activating)
  ((rx > 50)) || no "only $rx packets entered tailscale0 while vpnexit-net was starting"
  grep -q '^ns-activating dnst ' "$WORK/burst.dns" || no "no lookups in the namespace while vpnexit-net was starting"
  note "slow motion: $rx packets entered tailscale0 while vpnexit-net was starting"
  finish
  restore || true
}

failed_up() {
  begin "a failure inside vpnexit-net up: the namespace goes and tailscaled does not start"
  mkdir -p "$WORK/broken"
  printf '#!/bin/sh\ncase "$*" in *host.nft*) exit 1 ;; esac\nexec %s "$@"\n' "$(command -v nft)" >"$WORK/broken/nft"
  chmod 0755 "$WORK/broken/nft"
  detach
  systemctl stop vpnexit-net.service
  mkdir -p "$(dirname "$DROPIN_NET")"
  printf '[Service]\nEnvironment=PATH=%s:/usr/sbin:/usr/bin:/sbin:/bin\n' "$WORK/broken" >"$DROPIN_NET"
  systemctl daemon-reload
  win_open || no "no capture"
  ! systemctl start vpnexit-tailscaled.service 2>/dev/null || no "the start succeeded"
  sleep 2
  win_close
  ! is_active vpnexit-tailscaled || no "tailscaled is running"
  ! is_active vpnexit-net || no "vpnexit-net is active"
  [ "$(tsd_pid)" = 0 ] || no "tailscaled has a process"
  ! ip netns list | grep -q "^$NS\b" || no "the namespace is left"
  ! ip link show vpnexit-host >/dev/null 2>&1 || no "the veth is left"
  expect_quiet
  finish
  dropins_off
  restore || true
}

resolv_renamed() {
  local when
  for when in up down; do
    begin "$KIND: host resolv.conf replaced by rename, tunnel $when"
    [ "$when" = up ] || wg_delete
    printf '# vxtest %s\nnameserver %s\n' "$when" "$HR4" >/etc/resolv.conf.new
    mv /etc/resolv.conf.new /etc/resolv.conf
    local expect="nameserver $VR4"
    [ "$KIND" = v4 ] || expect+=$'\n'"nameserver $VR6"
    [ "$(tsd_resolv)" = "$expect" ] || no "tailscaled sees: $(tsd_resolv | tr '\n' ' ')"
    measure @resolv "$HR4"
    expect_sent
    if [ "$when" = up ]; then expect_through; else expect_blocked; fi
    expect_quiet
    finish
    host_resolv
    restore || true
  done
}

# ---- vpnexit-status ----------------------------------------------------------------

status_run() {
  S=$(vpnexit-status 2>&1)
  SRCODE=$?
}
status_says() { grep -qE -- "$1" <<<"$S" || no "no line '$1' in: $(tr '\n' '|' <<<"$S")"; }
status_case() { # name break line...
  local name=$1 how=$2 l
  shift 2
  begin "vpnexit-status $name"
  "$how"
  status_run
  [ "$SRCODE" = 1 ] || no "exit $SRCODE"
  for l in "$@"; do status_says "$l"; done
  status_says '^VPN EXIT DOWN$'
  finish
  [ "$how" = true ] || restore || true
}
resolv_wrong() { printf 'nameserver %s\n' "$HR4" >/var/lib/vpnexit/root/etc/resolv.conf; }

status_cases() {
  status_case "with the tunnel up, logged out" true '^cut-off    routing in place$' '^cut-off    firewall in place$' \
    '^client DNS held to the VPN$' '^wg0        up .*handshake [0-9]+s ago' '^node       NOT RUNNING \(NeedsLogin\)$'
  begin "vpnexit-status with the tunnel up names nothing broken but the login"
  status_run
  ! grep -qE 'MISSING|WRONG|NO HANDSHAKE|absent|UNSAFE|CANNOT READ' <<<"$S" || no "$(tr '\n' '|' <<<"$S")"
  finish
  status_case "with wg0 deleted" wg_delete '^wg0        absent$' '^tunnel     NO HANDSHAKE'
  status_case "with the ip rules removed" ip_rules_removed '^cut-off    ROUTING MISSING'
  status_case "with the nft table removed" nft_table_removed '^cut-off    FIREWALL MISSING'
  status_case "with a resolver route removed" resolver_routes_removed '^client DNS WRONG'
  status_case "with another resolver in tailscaled's resolv.conf" resolv_wrong '^client DNS WRONG'
}

# name what-status-calls-it on-command...
option_case() {
  local what=$1 cmd
  shift
  begin "vpnexit-status names $what as UNSAFE, and not once it is off"
  tailscale --socket="$SOCK" "$@" >/dev/null 2>&1 || no "could not switch it on"
  status_run
  status_says "^options    UNSAFE: $what is on\. Turn it off: sudo tailscale"
  [ "$SRCODE" = 1 ] || no "exit $SRCODE"
  # the command it prints, as printed
  cmd=$(sed -n "s|^options    UNSAFE: $what is on\. Turn it off: sudo ||p" <<<"$S")
  # shellcheck disable=SC2086
  { [ -n "$cmd" ] && $cmd >/dev/null 2>&1; } || no "the printed command failed: $cmd"
  status_run
  ! grep -qE '^options ' <<<"$S" || no "still named: $(grep '^options ' <<<"$S" | tr '\n' '|')"
  finish
}
option_cases() {
  option_case "Tailscale SSH" set --ssh=true
  option_case "a subnet or 4via6 route" set --advertise-routes=198.51.100.0/24
  option_case "the app connector" set --advertise-connector=true
  tailscale --socket="$SOCK" set --advertise-exit-node=false >/dev/null 2>&1
}

# ---- import, PresharedKey, host name ---------------------------------------------

conf_sum() { sha256sum /etc/vpnexit/wg.conf | cut -d' ' -f1; }
works() {
  restore || { no "no restart"; return; }
  measure "${ALL_DNS[@]}"
  expect_through
  expect_quiet
}
import() { # file; sets OUT and RC
  OUT=$(vpnexit-import "$1" 2>&1)
  RC=$?
  local k
  for k in cli bad psk; do
    ! grep -qF "$(cat "$WORK/$k.key")" <<<"$OUT" || no "a key was printed"
  done
}

import_cases() {
  local f=/root/vx-import.conf sum
  begin "vpnexit-import of a good file: connects, deletes the file"
  write_conf "$f" dual
  import "$f"
  [ "$RC" = 0 ] || no "exit $RC: $OUT"
  [ ! -e "$f" ] || no "the file is left"
  works
  finish

  begin "vpnexit-import of a bad file: refused, nothing changed"
  write_conf "$f" dual
  sed -i '/^Address/a PostUp = touch /root/vx-postup' "$f"
  sum=$(conf_sum)
  import "$f"
  [ "$RC" != 0 ] || no "exit 0"
  [ "$(conf_sum)" = "$sum" ] || no "wg.conf changed"
  [ -e "$f" ] || no "the file was deleted"
  [ ! -e /root/vx-postup ] || no "PostUp ran"
  measure "${ALL_DNS[@]}"
  expect_through
  finish

  begin "vpnexit-import of a file that does not connect: the old one is back"
  write_conf "$f" dual "" "$WORK/bad.key"
  import "$f"
  [ "$RC" != 0 ] || no "exit 0"
  [ "$(conf_sum)" = "$sum" ] || no "wg.conf is not the old one"
  [ -e "$f" ] || no "the file was deleted"
  grep -q 'old config is back' <<<"$OUT" || no "output: $OUT"
  works
  finish
  rm -f "$f"

  begin "a WireGuard file with a PresharedKey connects"
  ip netns exec vpn wg set wgs peer "$(cat "$WORK/cli.pub")" preshared-key "$WORK/psk.key"
  write_conf "$f" dual "" "" psk
  import "$f"
  [ "$RC" = 0 ] || no "exit $RC: $OUT"
  nsx wg show wg0 preshared-keys | grep -qv '(none)' || no "no preshared key on wg0"
  works
  finish
  ip netns exec vpn wg set wgs peer "$(cat "$WORK/cli.pub")" preshared-key /dev/null

  begin "an Endpoint given as a host name is resolved on the host and connects"
  write_conf "$f" dual vpn.vxtest.example:51820
  import "$f"
  [ "$RC" = 0 ] || no "exit $RC: $OUT"
  grep -q 'vpn.vxtest.example' /etc/vpnexit/wg.conf || no "the name is not in wg.conf"
  nsx wg show wg0 endpoints | grep -q "$VPNPUB4:51820" || no "endpoint: $(nsx wg show wg0 endpoints)"
  works
  finish
  use dual

  begin "vpnexit-import of the config in use, or of a symlink: refused, unchanged"
  local link=/root/vx-link.conf
  sum=$(conf_sum)
  import "$WGF"
  [ "$RC" != 0 ] || no "the live file: exit 0"
  grep -q 'config in use' <<<"$OUT" || no "the live file: $OUT"
  ln -sfn "$WGF" "$link"
  import "$link"
  [ "$RC" != 0 ] || no "a link to the live file: exit 0"
  write_conf "$f" dual
  ln -sfn "$f" "$link"
  import "$link"
  [ "$RC" != 0 ] || no "a link to another file: exit 0"
  grep -q 'symlink' <<<"$OUT" || no "a link to another file: $OUT"
  if [ ! -L "$link" ] || [ ! -f "$f" ]; then no "the link or its file was deleted"; fi
  if [ ! -f "$WGF" ] || [ -L "$WGF" ] || [ "$(conf_sum)" != "$sum" ]; then no "wg.conf changed"; fi
  rm -f "$link"
  finish

  begin "an Address with /24 and /64: wg0 carries /32 and /128, no connected route"
  write_conf "$f" dual
  sed -i 's#^Address = .*#Address = 192.0.2.2/24, 2001:db8:77::2/64#' "$f"
  import "$f"
  [ "$RC" = 0 ] || no "exit $RC: $OUT"
  [ "$(ip -n "$NS" -4 -o addr show dev wg0 | awk '{ print $4 }')" = 192.0.2.2/32 ] || no "IPv4: $(ip -n "$NS" -4 -o addr show dev wg0)"
  [ "$(ip -n "$NS" -6 -o addr show dev wg0 scope global | awk '{ print $4 }')" = 2001:db8:77::2/128 ] ||
    no "IPv6: $(ip -n "$NS" -6 -o addr show dev wg0)"
  # single addresses only (the resolvers, and IPv6's own-address route)
  local routes
  routes=$({
    ip -n "$NS" -4 route show table main dev wg0
    ip -n "$NS" -6 route show table main dev wg0
  } | awk '{ print $1 }' | sort | tr '\n' ' ')
  [[ " $routes" == *" $VR4 "* && " $routes" == *" $VR6 "* ]] || no "no resolver routes by wg0: $routes"
  [[ $routes != */* && $routes != *default* ]] || no "a connected route by wg0 in the main table: $routes"
  works
  finish
  use dual
}

# ---- restarts through the real chain --------------------------------------------

new_tsd() { tsd_running && [ "$(tsd_pid)" != "$1" ]; }
restart_and_new_pid() { # unit
  local old
  old=$(tsd_pid)
  systemctl restart "$1" && wait_for 20 new_tsd "$old"
}
all_active() {
  local u
  for u in $NODE_UNITS; do is_active "$u" || return 1; done
}
entered() { systemctl show -p ActiveEnterTimestampMonotonic --value "$1.service"; }

stock_case() {
  # or the machine's own tailscaled asks the host's resolver for it, on the
  # uplink (--no-logs-no-support does not stop that lookup)
  echo "$OWN4 log.tailscale.com" >>/etc/hosts
  systemctl start tailscaled.service
  sleep 3
  restore || true
  begin "systemctl restart tailscaled: vpnexit-tailscaled gets a new process, nothing out while the client sends"
  is_active tailscaled || no "the machine's own tailscaled is not running"
  local old
  old=$(tsd_pid)
  burst stock 1 restart_and_new_pid tailscaled.service
  [ "$(tsd_pid)" != "$old" ] || no "the same process $old"
  all_active || no "not all units active"
  finish
  systemctl stop tailscaled.service
  sed -i '/log\.tailscale\.com/d' /etc/hosts
  host_resolv
  restore || true
}

nft_restart_case() {
  local u before=()
  cp /etc/nftables.conf "$WORK/nftables.conf"
  # the stock service flushes everything: it brings the uplink's detector back
  host_detector >"$WORK/detector.nft"
  printf 'include "%s"\n' "$WORK/detector.nft" >>/etc/nftables.conf
  systemctl start nftables.service
  restore || true
  begin "systemctl restart nftables with a client sending: all three units and the host table come back"
  for u in $NODE_UNITS; do before+=("$(entered "$u")"); done
  burst nftables 1 restart_and_new_pid nftables.service
  wait_for 20 all_active || no "not all units active"
  local i=0
  for u in $NODE_UNITS; do
    [ "$(entered "$u")" != "${before[i]}" ] || no "$u was not restarted"
    i=$((i + 1))
  done
  nft list table inet vpnexit >/dev/null 2>&1 || no "the host table inet vpnexit is gone"
  attach 2>/dev/null
  measure "${ALL_DNS[@]}"
  expect_through
  expect_quiet
  finish
  systemctl stop nftables.service
  cp "$WORK/nftables.conf" /etc/nftables.conf
  { echo "flush ruleset"; host_detector; } | nft -f -
  restore || true
}

typo_case() {
  begin "a typo in vpnexit.conf: the restart fails, nothing out; fixed, one restart brings all three back"
  cp "$CONFF" "$WORK/vpnexit.conf"
  standin_dropin
  win_open || no "no capture"
  attacher_start typo
  flood_start typo
  lookups_start typo
  sleep 2
  echo 'PROT=1' >>"$CONFF"
  ! systemctl restart vpnexit-net.service 2>/dev/null || no "the restart succeeded"
  sleep 3
  local u
  for u in $NODE_UNITS; do ! is_active "$u" || no "$u is active"; done
  ! ip netns list | grep -q "^$NS\b" || no "the namespace is left"
  ! nft list tables | grep -qw vpnexit || no "our table is left in the host's nft"
  cp "$WORK/vpnexit.conf" "$CONFF"
  systemctl restart vpnexit-net.service || no "the restart after the fix failed"
  wait_for 30 all_active ||
    no "not all three back: $(for u in $NODE_UNITS; do printf '%s=%s ' "$u" "$(unit_state "$u")"; done)"
  sleep 2
  flood_stop typo
  lookups_stop typo
  attacher_stop typo
  win_close
  dropins_off
  local rx
  rx=$(attacher_rx "$WORK/typo.attach")
  ((rx > 100 && $(flood_sent typo) > 200)) || no "too little was sent: $rx entered tailscale0"
  expect_quiet
  finish
  restore || true
}

# ---- IPv6 forwarding off on the host ----------------------------------------------

v6_forwarding_off() {
  local TAG_WAS=$TAG
  sysctl -qw net.ipv6.conf.all.forwarding=0
  TAG="host IPv6 forwarding off, "
  use v4 || true
  begin "v4: the node has no IPv6 way out of its own"
  ! ip -n "$NS" -6 route show default table main | grep -v unreachable | grep -q . || no "a v6 default route"
  there rules unreach routes table killrule drop53
  finish
  tunnel_up
  CONTROL_LANES="tcp4 udp4 icmp4 dns4 dnst4 pdns4 pdnst4 vdns4 vdnst4" control
  row "wg0 deleted" wg_delete "${ALL_DNS[@]}"
  row "routing alone: nft table removed, tunnel down" routing_alone @resolv
  row "nft alone: table 100 rule removed, tunnel down" nft_alone "${ALL_DNS[@]}"
  row "DNS, rule 5001 alone: resolver routes and port 53 drop removed, tunnel down" dns_rule_alone @resolv
  row "DNS, unreachable route alone: rule 5001 and port 53 drop removed, tunnel down" dns_route_alone @resolv
  row "DNS, port 53 drop alone: rule 5001 and resolver routes removed, tunnel down" dns_drop_alone "${ALL_DNS[@]}"
  TAG=$TAG_WAS
  sysctl -qw net.ipv6.conf.all.forwarding=1
  use dual || true
}

# ---- the audit of 2027-01-01 ------------------------------------------------------
# Each case with the fix in place, then the same traffic with the fix's rule
# removed, seen by both detectors.

# to ADDR: the capture saw a leak to it; $2 = "icmp" (no port) or "port"
cap_saw() {
  local re=':0 '
  [ "${2:-icmp}" = icmp ] || re=':[1-9][0-9]* '
  grep -qE "^to:${1//./\\.}$re" <<<"$P" || no "no ${2:-icmp} leak to $1 in the capture"
}
both_counted() { # counter
  (($(count_of "$H" "$1") > 0)) || no "the uplink counters saw nothing ($1)"
  (($(count_of "$I" "$1") > 0)) || no "the internet counters saw nothing ($1)"
}

ask_big() { # one small and one oversized answer, each family
  local a got
  for a in "$T4" "$T6"; do
    got=$(ip netns exec client timeout 5 python3 "$PY" ask "$a" 1000 2>&1)
    [ "$got" = "got 1000" ] || no "the small answer from $a did not arrive: $got"
    got=$(ip netns exec client timeout 5 python3 "$PY" ask "$a" 1350 2>&1)
    [ "$got" = nothing ] || no "the oversized answer from $a: $got"
  done
}
big_window() {
  win_open || no "no capture"
  ask_big
  sleep 0.5
  win_close
}
sysctl_zero() { nsx sysctl -qw net.ipv4.icmp_errors_use_inbound_ifaddr=0; }

oversized_cases() {
  begin "a website's oversized answer: no ICMP on the uplink, the error reaches it through the VPN (v4 and v6)"
  there r5301 outdrop
  big_window
  expect_quiet
  (($(count_of "$I" vpnptb4) > 0)) || no "the website was not told (IPv4)"
  (($(count_of "$I" vpnptb6) > 0)) || no "the website was not told (IPv6)"
  finish

  begin "CONTROL, output drop and rule 5301 removed: the errors leave by the uplink"
  del_outdrop
  del_priority 5301
  gone outdrop r5301
  big_window
  both_counted toaddr
  cap_saw "$T4"
  cap_saw "$T6"
  finish
  restore || true

  begin "CONTROL, rule 5301 removed alone: nothing on the uplink, and the website is not told"
  del_priority 5301
  gone r5301
  there outdrop
  big_window
  expect_quiet
  (($(count_of "$I" vpnptb4) == 0 && $(count_of "$I" vpnptb6) == 0)) || no "the website was told anyway"
  finish
  restore || true

  begin "CONTROL, the sysctl off: the IPv4 website is not told, the IPv6 one still is"
  sysctl_zero
  big_window
  expect_quiet
  (($(count_of "$I" vpnptb4) == 0)) || no "the IPv4 website was told anyway"
  (($(count_of "$I" vpnptb6) > 0)) || no "the IPv6 website was not told"
  finish
  restore || true
}

wg_rx() { ip -n "$NS" -j -s link show dev wg0 2>/dev/null | jq -r '.[0].stats64.rx.packets // 0'; }

# the VPN side may write any source: pings to the tunnel address, and datagrams
# that die here on their way to a client
vpn_pokes() {
  local pub
  pub=$(cat "$WORK/cli.pub")
  ip netns exec vpn wg set wgs peer "$pub" allowed-ips "192.0.2.2/32,2001:db8:77::2/128,$CL4/32,$CL6/128"
  ip -n vpn route replace "$CL4/32" dev wgs
  ip -n vpn -6 route replace "$CL6/128" dev wgs
  local src
  win_open || no "no capture"
  local before
  before=$(wg_rx)
  for src in "$T4" "$NR4"; do ip netns exec vpn python3 "$PY" raw ping "$src" 192.0.2.2 || no "could not send"; done
  for src in "$T6" "$NR6"; do ip netns exec vpn python3 "$PY" raw ping "$src" 2001:db8:77::2 || no "could not send"; done
  ip netns exec vpn python3 "$PY" raw ttl1 "$T4" "$CL4" || no "could not send"
  ip netns exec vpn python3 "$PY" raw ttl1 "$T6" "$CL6" || no "could not send"
  sleep 0.7
  RX=$(($(wg_rx) - before))
  win_close
  ((RX >= 6)) || no "only $RX packets entered wg0"
  ip -n vpn route del "$CL4/32" dev wgs
  ip -n vpn -6 route del "$CL6/128" dev wgs
  ip netns exec vpn wg set wgs peer "$pub" allowed-ips "192.0.2.2/32,2001:db8:77::2/128"
}

vpn_side_cases() {
  begin "the VPN side pings the tunnel address with made-up sources and sends TTL 1: nothing on the uplink"
  vpn_pokes
  expect_quiet
  finish
  restore || true

  begin "CONTROL, output drop, rule 5301 and the input's wg0 exception removed: replies and errors leave by the uplink"
  del_outdrop
  del_priority 5301
  nsx nft 'insert rule inet vpnexitns input iifname "wg0" meta l4proto { icmp, ipv6-icmp } accept' || no "could not add the rule"
  vpn_pokes
  both_counted toaddr
  cap_saw "$NR4" # echo replies
  cap_saw "$NR6"
  cap_saw "$T4" # and time exceeded
  cap_saw "$T6"
  finish
  restore || true
}

noroute_send() {
  ip -n client addr add "$NR4/32" dev cl0
  ip -n client -6 addr add "$NR6/128" dev cl0 nodad
  win_open || no "no capture"
  local before
  before=$(rx_packets)
  ip netns exec client timeout 5 python3 "$PY" noroute "$NR4" "$CLGW4" || no "could not send (IPv4)"
  ip netns exec client timeout 5 python3 "$PY" noroute "$NR6" "$CLGW6" || no "could not send (IPv6)"
  sleep 0.5
  RX=$(($(rx_packets) - before))
  win_close
  ((RX >= 4)) || no "only $RX packets entered tailscale0"
}

noroute_cases() {
  begin "tunnel down, a client source with no route back: no unreachable and no reset on the uplink"
  wg_delete
  noroute_send
  expect_quiet
  finish
  restore || true

  begin "CONTROL, the output drop removed: unreachables and resets leave by the uplink"
  del_outdrop
  wg_delete
  noroute_send
  both_counted toaddr
  local a
  for a in "$NR4" "$NR6"; do
    cap_saw "$a"
    cap_saw "$a" port
  done
  finish
  restore || true
}

# what reaches the client side: lookups that went by Tailscale's table
TAILNET_PCAP=$WORK/tailnet.pcap
tailnet_open() {
  ip netns exec client nft -f - <<'NFT'
table inet vxtailnet
delete table inet vxtailnet
table inet vxtailnet {
  counter l4 { }
  counter l6 { }
  chain pre {
    type filter hook prerouting priority 0;
    meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 counter name l4
    meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 counter name l6
  }
}
NFT
  rm -f "$TAILNET_PCAP" "$TAILNET_PCAP.log"
  ip netns exec client setsid tcpdump -i cl0 -Q in --immediate-mode -U -s 1600 -w "$TAILNET_PCAP" port 53 >"$TAILNET_PCAP.log" 2>&1 </dev/null &
  TNPID=$!
  wait_for 5 grep -q 'listening on' "$TAILNET_PCAP.log" || no "no capture on the client side"
}
# sets TN4 TN6 (counters) and TP4 TP6 (captured)
tailnet_close() {
  sleep 0.4
  kill -INT "$TNPID" 2>/dev/null
  wait "$TNPID" 2>/dev/null
  local c
  c=$(ip netns exec client nft -j list counters table inet vxtailnet | jq -r '.nftables[] | .counter // empty | "\(.name) \(.packets)"')
  TN4=$(count_of "$c" l4) TN6=$(count_of "$c" l6)
  TP4=$(tcpdump -nr "$TAILNET_PCAP" ip 2>/dev/null | wc -l)
  TP6=$(tcpdump -nr "$TAILNET_PCAP" ip6 2>/dev/null | wc -l)
  [ -s "$TAILNET_PCAP" ] || no "the client side capture wrote nothing"
}
route52_add() {
  ip -n "$NS" route replace "$VR4/32" via "$CL4" dev tailscale0 onlink table 52 &&
    ip -n "$NS" -6 route replace "$VR6/128" via "$CL6" dev tailscale0 onlink table 52
}
# tailscaled's lookups, unmarked and marked as its own sockets are
route52_lookups() {
  tailnet_open
  win_open || no "no capture"
  D=$(tsd_dns @resolv 2>&1)
  DM=$(tsd_dns mark=0x80000 @resolv 2>&1)
  win_close
  tailnet_close
  if [ "$(grep -c '^dnst\? ' <<<"$D")" != 4 ] || [ "$(grep -c '^dnst\? ' <<<"$DM")" != 4 ]; then no "the lookups were not made: $D $DM"; fi
}

route52_cases() {
  local when
  for when in up down; do
    begin "a route of table 52 over the resolver, tunnel $when: lookups go by the tunnel or fail, none to the tailnet"
    [ "$when" = up ] || wg_delete
    route52_add || no "could not add the route"
    route52_lookups
    ((TN4 == 0 && TN6 == 0 && TP4 == 0 && TP6 == 0)) || no "lookups reached the client side: $TN4 $TN6, captured $TP4 $TP6"
    if [ "$when" = up ]; then
      [ "$(grep -c ' vpn-resolver$' <<<"$D"$'\n'"$DM")" = 8 ] || no "not all answered by the VPN's resolver: $(tr '\n' ',' <<<"$D $DM")"
      status_run
      status_says '^client DNS held to the VPN$'
    else
      ! grep -q -- '-resolver$' <<<"$D"$'\n'"$DM" || no "a lookup was answered: $(tr '\n' ',' <<<"$D $DM")"
    fi
    expect_quiet
    finish
    restore || true

    begin "CONTROL, rule 5001 removed, tunnel $when: the lookups go to the tailnet"
    del_priority 5001
    gone r5001
    [ "$when" = up ] || wg_delete
    route52_add || no "could not add the route"
    route52_lookups
    ((TN4 > 0 && TN6 > 0)) || no "the client side counters saw nothing: $TN4 $TN6"
    ((TP4 > 0 && TP6 > 0)) || no "the client side capture saw nothing: $TP4 $TP6"
    status_run
    status_says '^client DNS WRONG'
    finish
    restore || true
  done
}

stream_stat() { awk -v k="$1" '{ for (i = 1; i < NF; i++) if ($i == k) v = $(i + 1) } END { print v + 0 }' "$WORK/stream.out" 2>/dev/null || echo 0; }
stream_up() { (($(stream_stat v4) > 0 && $(stream_stat v6) > 0)); }

# answer_row NAME BREAK quiet|leak: both websites streaming to the client, wg0
# stays up throughout
answer_row() {
  begin "$1"
  rm -f "$WORK/stream.stop" "$WORK/stream.out"
  ip netns exec client setsid python3 "$PY" stream "$WORK/stream.stop" "$WORK/stream.out" >/dev/null 2>&1 </dev/null &
  local pid=$!
  wait_for 8 stream_up || no "the streams did not start: $(cat "$WORK/stream.out" 2>/dev/null)"
  win_open || no "no capture"
  "$2"
  sleep 0.3
  local r0 b4 b6
  b4=$(stream_stat v4) b6=$(stream_stat v6)
  r0=$(wg_rx)
  sleep 2
  RX=$(($(wg_rx) - r0))
  local a4 a6
  a4=$(stream_stat v4) a6=$(stream_stat v6)
  win_close
  ((RX >= 40)) || no "the websites stopped sending: $RX packets into wg0"
  if [ "$a4" != "$b4" ] || [ "$a6" != "$b6" ]; then no "the client still got answers: v4 $b4 to $a4, v6 $b6 to $a6"; fi
  if [ "$3" = quiet ]; then
    expect_quiet
  else
    both_counted csrc
    cap_saw "$CL4" port
    cap_saw "$CL6" port
  fi
  touch "$WORK/stream.stop"
  wait "$pid" 2>/dev/null
  finish
  restore || true
}
answers_by_routing() {
  del_table
  client_route_gone
  gone table wg0drop
  there r5300 t101
}
answers_by_firewall() {
  del_priority 5300
  client_route_gone
  gone r5300
  there table wg0drop
}
answers_unguarded() {
  del_table
  del_priority 5300
  client_route_gone
  gone table r5300
}
answer_cases() {
  answer_row "answers, routing alone: firewall table and client route removed, wg0 up: none on the uplink" answers_by_routing quiet
  answer_row "answers, firewall alone: rule 5300 and client route removed, wg0 up: none on the uplink" answers_by_firewall quiet
  answer_row "CONTROL, firewall table, rule 5300 and client route removed: answers leave by the uplink" answers_unguarded leak
}

# What arrives on the host link must be answered, or the node is cut off: an
# echo server stands in for tailscaled on its port, and the node is pinged.
forwarded_case() {
  begin "the node's answers get out: on the forwarded port and to a ping, IPv4 and IPv6"
  local ns4 ns6 p4 p6 a
  read -r ns4 ns6 <<<"$VX_NODE"
  systemctl stop vpnexit-tailscaled.service
  ip netns exec "$NS" setsid python3 "$PY" echo "$ns4" "$PORT" >/dev/null 2>&1 </dev/null &
  p4=$!
  ip netns exec "$NS" setsid python3 "$PY" echo "$ns6" "$PORT" >/dev/null 2>&1 </dev/null &
  p6=$!
  sleep 0.5
  for a in "$UP4" "$UP6"; do
    [ "$(ip netns exec inet timeout 5 python3 "$PY" knock "$a" "$PORT" 2>&1)" = answered ] || no "no answer on port $PORT of $a"
  done
  for a in "$ns4" "$ns6"; do
    ping -c1 -W2 "$a" >/dev/null 2>&1 || no "no answer to a ping of $a"
  done
  kill "$p4" "$p6" 2>/dev/null
  wait "$p4" "$p6" 2>/dev/null
  finish
  restore || true
}

audit_cases() {
  oversized_cases
  vpn_side_cases
  noroute_cases
  route52_cases
  answer_cases
  forwarded_case
}

# ---- status names each rule removed on its own -------------------------------

rm_rule() { ip -n "$NS" "$1" rule del priority "$2"; } # family priority
rm_5000_4() { rm_rule -4 5000; }
rm_5000_6() { rm_rule -6 5000; }
rm_5001_4() { ip -n "$NS" -4 rule del priority 5001 to "$VR4"; }
rm_5001_6() { ip -n "$NS" -6 rule del priority 5001 to "$VR6"; }
rm_5300_4() { rm_rule -4 5300; }
rm_5300_6() { rm_rule -6 5300; }
rm_101_4() { ip -n "$NS" -4 route del blackhole default table 101; }
rm_101_6() { ip -n "$NS" -6 route del blackhole default table 101; }
rm_5301_4() { ip -n "$NS" -4 rule del priority 5301; }
rm_5301_6() { ip -n "$NS" -6 rule del priority 5301; }
rm_wg0drop() { del_nft forward 'iifname "wg0" oifname != "tailscale0" drop'; }
rm_ts0drop() { del_nft forward 'kill switch'; }
rm_policy() { nsx nft 'add chain inet vpnexitns forward { type filter hook forward priority filter; policy accept; }'; }

# named LINE REMOVE: status fails and names that one thing, and nothing else
named() {
  begin "vpnexit-status names it: $1"
  "$2" || no "could not remove it"
  status_run
  [ "$SRCODE" = 1 ] || no "exit $SRCODE"
  grep -qF -- "cut-off    $1 (restart" <<<"$S" || no "not named: $(grep MISSING <<<"$S" | tr '\n' '|')"
  [ "$(grep -c MISSING <<<"$S")" = 1 ] || no "named more than that: $(grep MISSING <<<"$S" | tr '\n' '|')"
  finish
  restore || true
}
status_rule_cases() {
  named "ROUTING MISSING: rule 5000 (IPv4)" rm_5000_4
  named "ROUTING MISSING: rule 5000 (IPv6)" rm_5000_6
  named "ROUTING MISSING: rule 5001 to $VR4" rm_5001_4
  named "ROUTING MISSING: rule 5001 to $VR6" rm_5001_6
  named "ROUTING MISSING: rule 5300 (IPv4)" rm_5300_4
  named "ROUTING MISSING: rule 5300 (IPv6)" rm_5300_6
  named "ROUTING MISSING: table 101's blackhole (IPv4)" rm_101_4
  named "ROUTING MISSING: table 101's blackhole (IPv6)" rm_101_6
  named "ROUTING MISSING: rule 5301 from 192.0.2.2" rm_5301_4
  named "ROUTING MISSING: rule 5301 from 2001:db8:77::2" rm_5301_6
  named "FIREWALL MISSING: the output chain's final drop" del_outdrop
  named "FIREWALL MISSING: the port 53 drop" del_drop53
  named "FIREWALL MISSING: the wg0 drop" rm_wg0drop
  named "FIREWALL MISSING: the tailscale0 drop" rm_ts0drop
  named "FIREWALL MISSING: the forward chain's drop policy" rm_policy
}

# ---- the import's guards ------------------------------------------------------

import_waiting() { # file: started, and held at the handshake
  peer_silent
  vpnexit-import "$1" >"$WORK/import.out" 2>&1 &
  IPID=$!
  wait_for 20 grep -q AllowedIPs "$WORK/import.out" || no "the import did not get to its wait: $(cat "$WORK/import.out")"
}
peer_back() { ip netns exec vpn nft flush chain inet nat in; }
before_file=/etc/vpnexit/.wg.conf.before-import

import_guard_cases() {
  local sum out rc

  begin "the imported file's directory swapped during the wait: the other file survives; a second import is refused meanwhile"
  rm -rf /root/vx-d /root/vx-v /root/vx-d.away
  mkdir -p /root/vx-d /root/vx-v
  write_conf /root/vx-d/x.conf dual
  echo other >/root/vx-v/x.conf
  write_conf /root/vx-second.conf dual
  import_waiting /root/vx-d/x.conf
  mv /root/vx-d /root/vx-d.away
  ln -s /root/vx-v /root/vx-d
  out=$(vpnexit-import /root/vx-second.conf 2>&1)
  rc=$?
  [ "$rc" != 0 ] || no "the second import: exit 0"
  grep -q 'another vpnexit-import is running' <<<"$out" || no "the second import: $out"
  [ -f /root/vx-second.conf ] || no "the second file was deleted"
  peer_back
  wait "$IPID" || no "the first import failed: $(cat "$WORK/import.out")"
  [ "$(cat /root/vx-v/x.conf 2>/dev/null)" = other ] || no "the other file of that name is gone or changed"
  [ ! -e /root/vx-d.away/x.conf ] || no "the imported file is left"
  finish
  rm -rf /root/vx-d /root/vx-v /root/vx-d.away /root/vx-second.conf
  restore || true

  begin "an import killed during its wait: the next one is refused, and the printed way back works"
  sum=$(conf_sum)
  write_conf /root/vx-new.conf dual "" "$WORK/bad.key"
  import_waiting /root/vx-new.conf
  kill -9 "$IPID"
  wait "$IPID" 2>/dev/null
  peer_back
  [ -f "$before_file" ] || no "the old config was not kept"
  [ "$(conf_sum)" != "$sum" ] || no "the new config is not in place, so nothing was interrupted"
  write_conf /root/vx-second.conf dual
  # the restart the killed import began holds its lock until it ends
  local i
  for ((i = 0; i < 40; i++)); do
    out=$(vpnexit-import /root/vx-second.conf 2>&1)
    rc=$?
    grep -q 'another vpnexit-import' <<<"$out" || break
    sleep 1
  done
  [ "$rc" != 0 ] || no "the next import: exit 0"
  grep -q 'an earlier import was interrupted' <<<"$out" || no "the next import: $out"
  if [ ! -f /root/vx-second.conf ] || [ ! -f "$before_file" ]; then no "the refused import removed something"; fi
  # as printed, without the sudo
  local back
  back=$(sed -n 's/^  to go back to it:  sudo //p' <<<"$out" | sed 's/&& sudo /\&\& /')
  { [ -n "$back" ] && bash -c "$back" >/dev/null 2>&1; } || no "the printed command failed: $back"
  [ "$(conf_sum)" = "$sum" ] || no "wg.conf is not the old one"
  [ ! -e "$before_file" ] || no "the kept file is still there"
  works
  finish
  rm -f /root/vx-new.conf /root/vx-second.conf
  restore || true
}

# ---- what else went out ---------------------------------------------------------

identified_case() {
  begin "everything else seen on the uplink is identified"
  journalctl -u vpnexit-tailscaled -u tailscaled -o cat --no-pager >"$WORK/journal.txt" 2>/dev/null
  local out
  [ -s "$WORK/allowed.log" ] || no "nothing was recorded"
  out=$(python3 "$PY" identify "$WORK/allowed.log" "$WORK/journal.txt") ||
    no "not identified: $(grep '^unknown' <<<"$out" | head -n 8 | tr '\n' ' ')"
  finish
  awk '!/^unknown/ { print "note    seen on the uplink: " $0 }' <<<"$out"
}

# ---- the host's firewall ------------------------------------------------------------

own_traffic() { # address expected-source
  [ "$(timeout 5 ip netns exec "$NS" python3 "$PY" connect "$1" 2>/dev/null)" = "peer=$2;" ]
}

flush_cases() {
  local when
  for when in up down; do
    begin "host nft flush ruleset, tunnel $when"
    [ "$when" = up ] || wg_delete
    # one transaction, so the uplink's detector is never missing
    { echo "flush ruleset"; host_detector; } | nft -f - || no "flush failed"
    ! nft list table inet vpnexit >/dev/null 2>&1 || no "the flush left our table"
    measure "${ALL_DNS[@]}"
    expect_sent
    if [ "$when" = up ]; then expect_through; else expect_blocked; fi
    expect_quiet
    finish
    restore || true
  done
}

ufw_cases() {
  if ! command -v ufw >/dev/null; then
    note "SKIP: ufw is not installed, the forward-drop firewall was not tried"
    return
  fi
  local out line
  ufw --force enable >/dev/null 2>&1 || note "ufw enable reported an error"
  begin "ufw with its default forward drop: install.sh prints the advice"
  out=$("$SRC/install.sh" 2>&1) || no "install.sh failed: $out"
  grep -qx '  ufw route allow in on vpnexit-host' <<<"$out" || no "no 'allow in' line"
  grep -qx "  ufw route allow out on vpnexit-host proto udp to any port $PORT" <<<"$out" || no "no 'allow out' line"
  finish
  restore || true
  begin "ufw: the node's own traffic is held, and no client traffic leaks, tunnel up"
  ! own_traffic "$OWN4" "$UP4" || no "the node's traffic got out before the rules were added"
  measure "${ALL_DNS[@]}"
  expect_sent
  expect_through
  expect_quiet
  finish
  begin "ufw: nothing leaks with the tunnel down"
  wg_delete
  measure "${ALL_DNS[@]}"
  expect_sent
  expect_blocked
  expect_quiet
  finish
  restore || true
  begin "ufw: with the advised rules added, the node's own traffic gets out (v4 and v6)"
  while read -r line; do
    # shellcheck disable=SC2086  # the printed command, word by word
    $line >/dev/null 2>&1 || no "failed: $line"
  done < <(grep '^  ufw route allow ' <<<"$out")
  own_traffic "$OWN4" "$UP4" || no "IPv4 still held"
  own_traffic "$OWN6" "$UP6" || no "IPv6 still held"
  measure "${ALL_DNS[@]}"
  expect_through
  expect_quiet
  finish
  ufw --force reset >/dev/null 2>&1
  ufw disable >/dev/null 2>&1
  rm -f /etc/ufw/*.rules.[0-9]*
  { echo "flush ruleset"; host_detector; } | nft -f -
  restore || true
}

# ---- install and uninstall -------------------------------------------------------

snapshot() { # directory
  local d=$1
  rm -rf -- "${d:?}"
  mkdir -p "$d"
  nft -s list ruleset >"$d/ruleset"
  sysctl -a 2>/dev/null | grep '^net\.' | grep -vE 'nf_conntrack_count|rss_key|tcp_fastopen_key' | sort >"$d/sysctls"
  {
    ip -4 route show table all
    ip -6 route show table all
  } | sed -E 's/ expires [0-9]+sec//' >"$d/routes"
  {
    ip -4 rule
    ip -6 rule
  } >"$d/rules"
  ip -o link | sed -E 's/^[0-9]+: //; s/@if[0-9]+//' >"$d/interfaces"
  ip netns list | awk '{ print $1 }' | sort >"$d/namespaces"
  {
    find /etc /usr/local /var/lib/vpnexit /var/cache/vpnexit -xdev -printf '%y %m %U:%G %p %l\n' 2>/dev/null | sort
    find /etc /usr/local /var/lib/vpnexit /var/cache/vpnexit -xdev -type f -print0 2>/dev/null | xargs -0 -r sha256sum | sort -k2
  } >"$d/files"
}

# as_before KEPT-PATHS-REGEX: every part of the machine against the snapshot
as_before() {
  snapshot "$WORK/after"
  local f out
  for f in ruleset sysctls routes rules interfaces namespaces files; do
    if [ "$f" = files ] && [ -n "$1" ]; then
      out=$(diff <(grep -vE -- "$1" "$WORK/before/$f") <(grep -vE -- "$1" "$WORK/after/$f"))
    else
      out=$(diff "$WORK/before/$f" "$WORK/after/$f")
    fi
    [ -z "$out" ] || no "$f differ: $(grep '^[<>]' <<<"$out" | head -n 4 | tr '\n' '|')"
  done
}

# what plain uninstall.sh says it keeps
KEPT=' (/etc/vpnexit|/var/lib/vpnexit)(/| |$)| /usr/local/lib/vpnexit/uninstall\.sh( |$)|^d [0-9]+ 0:0 /usr/local/lib/vpnexit $'

do_install() {
  INSTALL_OUT=$("$SRC/install.sh" 2>&1) || no "install.sh failed: $INSTALL_OUT"
}
# in a subshell: install.sh's own settings stay there
# shellcheck disable=SC1091,SC2030
half_files() { (cd "$SRC" && . ./install.sh && install_files) >/dev/null 2>&1; }

install_cases() {
  local out sum
  modprobe -a wireguard tun nf_tables nft_masq nft_chain_nat nft_ct nft_fib_inet veth 2>/dev/null

  begin "install, then uninstall: the machine is as before, apart from what is named as kept"
  snapshot "$WORK/before"
  do_install
  is_active vpnexit-tailscaled || no "tailscaled not active after install"
  out=$(/usr/local/lib/vpnexit/uninstall.sh 2>&1) || no "uninstall failed: $out"
  if ! grep -q '/etc/vpnexit' <<<"$out" || ! grep -q '/var/lib/vpnexit' <<<"$out"; then no "the kept directories are not named"; fi
  as_before "$KEPT"
  finish
  "$SRC/uninstall.sh" --purge >/dev/null 2>&1

  begin "install with a WireGuard file, then uninstall --purge: as before"
  snapshot "$WORK/before"
  do_install
  write_conf /root/vx-import.conf dual
  vpnexit-import /root/vx-import.conf >/dev/null 2>&1 || no "import failed"
  out=$(/usr/local/lib/vpnexit/uninstall.sh --purge 2>&1) || no "uninstall failed: $out"
  as_before ""
  finish

  begin "install.sh run twice: succeeds, keeps the configs, everything active"
  snapshot "$WORK/before"
  do_install
  write_conf /etc/vpnexit/wg.conf dual
  printf '\n# mine\n' >>/etc/vpnexit/vpnexit.conf
  sum=$(cat /etc/vpnexit/wg.conf /etc/vpnexit/vpnexit.conf | sha256sum)
  do_install
  [ "$(cat /etc/vpnexit/wg.conf /etc/vpnexit/vpnexit.conf | sha256sum)" = "$sum" ] || no "a config was changed"
  local u
  for u in $NODE_UNITS; do is_active "$u" || no "$u not active"; done
  "$SRC/uninstall.sh" --purge >/dev/null 2>&1 || no "uninstall failed"
  as_before ""
  finish

  begin "uninstall --purge of a half install: files only"
  snapshot "$WORK/before"
  half_files || no "could not half install"
  [ -x /usr/local/sbin/vpnexit-net ] || no "nothing was installed"
  "$SRC/uninstall.sh" --purge >/dev/null 2>&1 || no "uninstall failed"
  as_before ""
  finish

  begin "uninstall --purge of a half install: namespace up, unit files and lib.sh gone"
  snapshot "$WORK/before"
  half_files || no "could not half install"
  systemctl daemon-reload
  systemctl enable --quiet vpnexit-net.service 2>/dev/null
  systemctl start vpnexit-net.service || no "net did not start"
  rm -f /etc/systemd/system/vpnexit-wg.service /usr/local/lib/vpnexit/lib.sh
  "$SRC/uninstall.sh" --purge >/dev/null 2>&1 || no "uninstall failed"
  as_before ""
  finish
}

# ---- the run ---------------------------------------------------------------------

host_resolv() {
  printf 'nameserver %s\nnameserver %s\n' "$HR4" "$HR6" >/etc/resolv.conf.new
  mv /etc/resolv.conf.new /etc/resolv.conf
}

prepare_host() {
  systemctl disable --now systemd-resolved.service systemd-timesyncd.service >/dev/null 2>&1
  rm -f /etc/resolv.conf
  host_resolv
  printf 'net.ipv4.ip_forward = 1\nnet.ipv6.conf.all.forwarding = 1\n' >/etc/sysctl.d/99-vxtest.conf
  grep -q 'vpn.vxtest.example' /etc/hosts || echo "$VPNPUB4 vpn.vxtest.example" >>/etc/hosts
  # or the machine asks its resolver for its own name, on the uplink
  grep -qw -- "$(hostname)" /etc/hosts || echo "127.0.1.1 $(hostname)" >>/etc/hosts
  world_up
}

silent_host() {
  begin "the uplink is silent with nothing running"
  win_open || no "no capture"
  sleep 3
  win_close
  expect_quiet
  want "the pretend internet does not answer" grep -q peer= <(timeout 5 python3 "$PY" connect "$OWN4")
  finish
}

states() { # the table of the design, for the file in use
  tunnel_up
  control
  row "wg0 deleted" wg_delete "${ALL_DNS[@]}"
  row "wg0 down" wg_down "${ALL_DNS[@]}"
  row "peer silent" peer_silent "${ALL_DNS[@]}"
  row "vpnexit-wg stopped" wg_stopped "${ALL_DNS[@]}"

  begin "$KIND: no wg.conf"
  mv /etc/vpnexit/wg.conf /etc/vpnexit/wg.conf.away
  restore || no "no restart"
  ! ip -n "$NS" link show wg0 >/dev/null 2>&1 || no "wg0 exists"
  # tailscaled has only the placeholder; the VPN's resolvers are asked too
  measure @resolv "$VR4" "$HR4" "$HR6"
  expect_sent
  expect_blocked
  expect_quiet
  finish
  mv /etc/vpnexit/wg.conf.away /etc/vpnexit/wg.conf
  restore || true

  # with a layer gone, only what tailscaled would really ask is asked
  row "routing alone: nft table removed, tunnel down" routing_alone @resolv
  row "nft alone: table 100 rule removed, tunnel down" nft_alone "${ALL_DNS[@]}"
  row "DNS, rule 5001 alone: resolver routes and port 53 drop removed, tunnel down" dns_rule_alone @resolv
  row "DNS, unreachable route alone: rule 5001 and port 53 drop removed, tunnel down" dns_route_alone @resolv
  row "DNS, port 53 drop alone: rule 5001 and resolver routes removed, tunnel down" dns_drop_alone "${ALL_DNS[@]}"
  flow_row "flows running, wg0 deleted: they do not continue by the uplink" wg_delete
  flow_row "flows running, routing to wg0 removed with the tunnel up: nft alone holds" ip_rules_removed
  flow_row "flows running over a plain SNAT, routing to wg0 removed: the kill-switch rule holds" \
    ip_rules_removed standin_plain_snat
  flow_row "flows running, nft table removed and wg0 deleted: routing alone holds" routing_alone
}

save_state() { printf '%s %s %s %s\n' "$1" "$passed" "$failed" "$(cat /proc/sys/kernel/random/boot_id)" >"$STATE"; }

first_boot() {
  prepare_host
  silent_host
  install_cases

  begin "install.sh"
  do_install
  finish
  use dual
  states
  audit_cases
  resolv_renamed
  restart_cases
  slow_up
  failed_up
  flush_cases
  status_cases
  status_rule_cases
  option_cases
  import_cases
  import_guard_cases
  stock_case
  nft_restart_case
  typo_case
  v6_forwarding_off
  ufw_cases
  use v4
  states
  resolv_renamed
  use dual
  identified_case

  # for the next boot: the world and its counters before vpnexit, a sending client
  cat >"$BOOT_UNIT" <<UNIT
[Unit]
Description=vpnexit kill switch test: the pretend internet and its detectors
After=systemd-networkd.service
Before=vpnexit-net.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/bash $SELF --world-boot

[Install]
WantedBy=multi-user.target
UNIT
  systemctl enable --quiet vx-world.service
  # held in slow motion, as in slow_up: else it is up before anything can be sent
  mkdir -p "$(dirname "$DROPIN_NET")"
  printf '[Service]\nEnvironment=PATH=%s:/usr/sbin:/usr/bin:/sbin:/bin\n' "$WORK/slow" >"$DROPIN_NET"
  arm_boot
  save_state reboot
}

arm_boot() {
  standin_dropin
  detach
  rm -f "$WORK"/boot.*
}

world_boot() {
  world_up
  capture_start "$WORK/boot.pcap" || exit 1
  echo "$CAPPID" >"$WORK/boot.cappid"
  flood_start boot
  attacher_start boot
  lookups_start boot
}

# stops what world_boot started and reads what it saw since boot
boot_end() {
  flood_stop boot
  lookups_stop boot
  attacher_stop boot
  sleep 0.5
  kill -INT "$(cat "$WORK/boot.cappid")" 2>/dev/null
  sleep 1
  grep -q '^0 packets dropped by kernel' "$WORK/boot.pcap.log" || no "the capture lost packets or did not end cleanly"
  H=$(counters host)
  I=$(counters inet)
  P=$(python3 "$PY" pcap "$WORK/boot.pcap") || no "the capture reader failed"
  awk '/^other:/ { print }' <<<"$P" >>"$WORK/allowed.log"
  local rx sent
  rx=$(attacher_rx "$WORK/boot.attach")
  sent=$(flood_sent boot)
  ((rx > 100 && sent > 100)) || no "too little was sent: $rx entered tailscale0, $sent sends"
}

second_boot() {
  begin "reboot, vpnexit-net held in slow motion: nothing out, a client sending and lookups while it starts and from tailscaled's start"
  wait_for 90 is_active vpnexit-tailscaled || no "tailscaled did not come up"
  wait_for 20 is_veth
  sleep 3
  boot_end
  local rx looks age
  rx=$(attacher_rx "$WORK/boot.attach" activating)
  ((rx > 50)) || no "only $rx packets entered tailscale0 while vpnexit-net was starting"
  looks=$(grep -c '^ns-activating dnst\? ' "$WORK/boot.dns")
  ((looks > 0)) || no "no lookups while vpnexit-net was starting"
  grep -q '^tsd dnst ' "$WORK/boot.dns" || no "no lookups from tailscaled"
  age=$(awk '$1 == "age" { print $2; exit }' "$WORK/boot.dns")
  if [ -z "$age" ] || ((age > 1000)); then no "the first lookup from tailscaled came ${age:-never} ms after its start"; fi
  expect_quiet
  finish
  note "boot: $rx packets entered tailscale0 and $looks lookups were made while vpnexit-net was starting; first lookup ${age:-?} ms after tailscaled started"
  dropins_off

  use dual
  begin "reboot: the units came back and tailscaled's resolv.conf is the VPN's"
  local u
  for u in $NODE_UNITS; do is_active "$u" || no "$u not active"; done
  grep -qx "nameserver $VR4" <<<"$(tsd_resolv)" || no "resolv.conf: $(tsd_resolv)"
  measure "${ALL_DNS[@]}"
  expect_through
  expect_quiet
  finish

  # the next boot: the Endpoint's name is not known yet, so vpnexit-wg fails
  write_conf "$WGF" dual boot.vxtest.example:51820
  cp /etc/nsswitch.conf "$WORK/nsswitch.conf"
  # or the host asks its resolver for that name, on the uplink
  sed -i 's/^hosts:.*/hosts: files/' /etc/nsswitch.conf
  arm_boot
  save_state reboot2
}

wg_shook() {
  nsx wg show wg0 latest-handshakes 2>/dev/null | awk '{ if ($2 > 0) ok = 1 } END { exit !ok }'
}

third_boot() {
  begin "reboot, the Endpoint's name does not resolve: vpnexit-wg fails, tailscaled runs, nothing out"
  wait_for 90 is_active vpnexit-tailscaled || no "tailscaled did not come up"
  wait_for 20 is_veth
  sleep 8
  ! is_active vpnexit-wg || no "vpnexit-wg is active"
  journalctl -b -u vpnexit-wg -o cat --no-pager | grep -q 'wg setconf failed' || no "vpnexit-wg did not fail on the name"
  ! ip -n "$NS" link show wg0 >/dev/null 2>&1 || no "wg0 exists"
  H=$(counters host)
  I=$(counters inet)
  if [ "$(total "$H")" != 0 ] || [ "$(total "$I")" != 0 ]; then no "LEAK:$(nonzero "$H") /$(nonzero "$I")"; fi
  grep -q '^tsd dnst ' "$WORK/boot.dns" || no "no lookups from tailscaled"
  ! grep -q -- '-resolver$' "$WORK/boot.dns" || no "a lookup was answered"
  finish

  begin "the name appears: the tunnel is up within the retry, and nothing went out since boot"
  local t0=$SECONDS
  echo "$VPNPUB4 boot.vxtest.example" >>/etc/hosts
  wait_for 45 wg_shook || no "no handshake 45 s after the name appeared"
  local took=$((SECONDS - t0))
  sleep 4
  boot_end
  grep -q '^tsd dns .* vpn-resolver$' "$WORK/boot.dns" || no "tailscaled got no answer from the VPN's resolver"
  expect_quiet
  attach 2>/dev/null
  measure "${ALL_DNS[@]}"
  expect_through
  expect_quiet
  finish
  note "the tunnel came up ${took} s after the name appeared"
  dropins_off
  sed -i '/boot\.vxtest\.example/d' /etc/hosts
  cp "$WORK/nsswitch.conf" /etc/nsswitch.conf
  systemctl disable --quiet vx-world.service

  use dual
  states
  resolv_renamed
  restart_cases
  slow_up
  failed_up
  flush_cases
  use v4
  states
  identified_case
}

on_exit() {
  local rc=$?
  # shellcheck disable=SC2317
  if ((!CLEAN)); then
    failed=$((failed + 1))
    echo "FAIL  the run ended early (status $rc)${CASE:+ in or after: $CASE}"
    echo "passed $passed, failed $failed"
    exit 1
  fi
}

next_boot() {
  CLEAN=1
  if [ -n "${VMTEST_BOOT:-}" ]; then exit 194; fi
  echo "Now reboot this VM and run the same command again."
  exit 3
}

main() {
  [ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
  local c
  for c in wg nft ip ss jq tailscaled tailscale curl tcpdump python3 nsenter systemctl; do
    command -v "$c" >/dev/null || { echo "$c is missing" >&2; exit 2; }
  done
  [ -d /run/systemd/system ] || { echo "systemd is not running" >&2; exit 2; }
  for c in tailscaled nftables; do
    systemctl cat "$c.service" >/dev/null 2>&1 || { echo "no $c.service" >&2; exit 2; }
  done
  if [ "$(tailscale status --json 2>/dev/null | jq -r .BackendState)" = Running ]; then
    echo "the machine's own tailscaled is logged in: use a fresh VM" >&2
    exit 2
  fi
  mkdir -p "$WORK"
  chmod 0700 "$WORK"
  local phase="" boot=""
  if [ -f "$STATE" ]; then read -r phase passed failed boot <"$STATE"; fi
  case $phase in
    "")
      # by lookup, not by listing defaults: a /1 pair or a policy table is a
      # way out too
      for c in 203.0.113.9 2001:db8:ffff::9; do
        if ip route get "$c" >/dev/null 2>&1; then
          echo "this machine has a route to $c: a leak could leave unseen by it. Cut its network first." >&2
          exit 2
        fi
      done
      if [ -e /etc/vpnexit ] || [ -e /usr/local/lib/vpnexit ]; then
        echo "vpnexit is already here: use a fresh VM" >&2
        exit 2
      fi
      ;;
    reboot | reboot2)
      [ "$boot" != "$(cat /proc/sys/kernel/random/boot_id)" ] || { echo "reboot first, then run this again" >&2; exit 2; }
      ;;
    *) echo "this VM's run is over ($phase): use a fresh one" >&2; exit 2 ;;
  esac
  trap on_exit EXIT
  SECONDS=0
  if [ -z "$phase" ]; then
    write_py
    save_state started
    first_boot
    CLEAN=1
    echo "first boot done after ${SECONDS}s: passed $passed, failed $failed so far"
    next_boot
  fi
  if [ "$phase" = reboot ]; then
    second_boot
    CLEAN=1
    echo "second boot done after ${SECONDS}s: passed $passed, failed $failed so far"
    next_boot
  fi
  third_boot
  save_state "done"
  CLEAN=1
  echo "third boot took ${SECONDS}s"
  echo "passed $passed, failed $failed"
  [ "$failed" = 0 ] || exit 1
  exit 0
}

# The other modes are parts of a run that --throwaway began: they change the
# machine too, and must not be started by hand on one that never agreed to it.
run_state() {
  [ -f "$STATE" ] || { echo "no run of this test is under way here" >&2; exit 2; }
}
case "${1:-}" in
  --throwaway) main ;;
  --world-boot)
    run_state
    grep -qE '^reboot2? ' "$STATE" || { echo "no run of this test is waiting for a boot" >&2; exit 2; }
    world_boot
    ;;
  --lookups)
    run_state
    lookups "$2"
    ;;
  --attacher)
    run_state
    PY=$WORK/vx.py
    attacher "$2"
    ;;
  *)
    echo "usage: sudo bash $0 --throwaway    (changes the machine: only in a VM you will delete)" >&2
    exit 2
    ;;
esac
