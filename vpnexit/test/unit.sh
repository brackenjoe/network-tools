#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Joe Fernandez
# Offline tests, no root: the parsers, the derived addresses, the firewall
# detection, and the order of vpnexit-net and vpnexit-wg with stubbed commands.
# The kill switch itself can only be proved in a VM.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source-path=SCRIPTDIR source=../lib.sh
. "$here/lib.sh"
T=$(mktemp -d)
trap 'rm -rf -- "${T:?}"' EXIT

passed=0 failed=0
ok() { passed=$((passed + 1)); }
no() {
  failed=$((failed + 1))
  echo "FAIL: $*"
}
# t NAME COMMAND...: must succeed. f NAME COMMAND...: must fail.
t() {
  local name=$1
  shift
  if "$@" >"$T/out" 2>&1; then ok; else no "$name: $(cat "$T/out")"; fi
}
f() {
  local name=$1
  shift
  if "$@" >"$T/out" 2>&1; then no "$name (accepted)"; else ok; fi
}
eq() { if [ "$2" = "$3" ]; then ok; else no "$1: got '$2', want '$3'"; fi; }

# made up at run time, never a real one
mkkey() { head -c32 /dev/urandom | base64; }
K1=$(mkkey) K2=$(mkkey) K3=$(mkkey)

# ---- vpnexit.conf
conf() { printf '%s\n' "$@" >"$T/c"; }
cload() { conf "$@"; conf_load "$T/c"; }

t "shipped conf" conf_load "$here/vpnexit.conf"
conf_load "$here/vpnexit.conf"
eq "shipped port" "$PORT" 41743
eq "HOST4" "$HOST4" 10.181.175.1
eq "NS4" "$NS4" 10.181.175.2
eq "HOST6" "$HOST6" fd6f:33b4:8e43::1
eq "NS6" "$NS6" fd6f:33b4:8e43::2
conf_load "$T/absent"
eq "defaults" "$PORT $NET4 $NET6 $MTU" "41743 10.181.175.0/30 fd6f:33b4:8e43::/126 1420"
cload "MTU=1280"
eq "one key, rest default" "$PORT $MTU" "41743 1280"
cload "# c" "" "  PORT=1024  " "NET4=172.16.0.252/30" "NET6=fd00::4/126"
eq "good values" "$PORT $HOST4 $NS4 $HOST6 $NS6" "1024 172.16.0.253 172.16.0.254 fd00::5 fd00::6"
cload "NET4=192.16""8.9.8/30"
eq "third private block" "$NS4" "192.16""8.9.10"
printf 'PORT=2000\r\n' >"$T/c"
t "CRLF conf" conf_load "$T/c"

for bad in PORT=41641 PORT=1023 PORT=65536 PORT=041743 PORT= PORT=x "PORT = 2000" "PORT=2000 # x" \
  MTU=1279 MTU=1501 MTU=09000 NET4=10.0.0.0/24 NET4=10.0.0.1/30 NET4=198.51.100.0/30 \
  NET4=172.32.0.0/30 NET4=10.0.0.010/30 NET4=10.0.0.256/30 NET6=fd00::/64 NET6=fd00::1/126 \
  NET6=2001:db8::/126 NET6=fc00::/126 NET6=fd00:::/126 NET6=fd00::1::/126 NET6=fd00:1/126 \
  IFACE=eth0 port=2000 nonsense; do
  conf "$bad"
  f "conf $bad" conf_load "$T/c"
done
conf PORT=2000 PORT=2001
f "repeated key" conf_load "$T/c"
# shellcheck disable=SC2016  # written literally: it must not run
printf 'PORT=$(touch %s/ran)\n`touch %s/ran`\n' "$T" "$T" >"$T/c"
f "command substitution refused" conf_load "$T/c"
f "command substitution not run" test -e "$T/ran"

# ---- addresses
eq "ip6 short form" "$(ip6_text "$(ip6_hex 2001:DB8:0:0:0:0:0:1)")" 2001:db8::1
eq "ip6 zero" "$(ip6_text "$(ip6_hex ::)")" ::
t "overlap same /30" cidr_overlap 10.181.175.0/30 10.181.175.0/24
t "overlap host route" cidr_overlap 10.181.175.0/30 10.181.175.2
f "no overlap" cidr_overlap 10.181.175.0/30 10.181.176.0/24
t "overlap v6" cidr_overlap fd6f:33b4:8e43::/126 fd6f:33b4:8e43::/48
f "no overlap v6" cidr_overlap fd6f:33b4:8e43::/126 fe80::/64
f "no overlap v6 partial nibble" cidr_overlap fd00::/126 fd80::/9

# ---- the WireGuard file
good() {
  cat <<CONF
[Interface]
# a comment
PrivateKey = $K1
Address = 192.0.2.2/32
DNS = 192.0.2.53

[Peer]
PublicKey = $K2
AllowedIPs = 0.0.0.0/0
Endpoint = vpn.example.net:51820
CONF
}
conf_load "$here/vpnexit.conf"
W=$T/wg
: >"$T/errors"
# stdin is the file. The errors are kept, to look for keys in them.
accept() {
  cat >"$W"
  if wg_check "$W" 2>>"$T/errors"; then ok; else no "wg $1 refused"; fi
}
refuse() {
  cat >"$W"
  if wg_check "$W" 2>>"$T/errors"; then no "wg $1 accepted"; else ok; fi
}

accept "good v4" < <(good)
eq "addrs" "${WG_ADDRS[*]}" 192.0.2.2/32
eq "dns" "${WG_DNS[*]}" 192.0.2.53
eq "endpoint" "$WG_ENDPOINT" vpn.example.net:51820
eq "no v6" "$WG_V6" 0

accept "v4 and v6" < <(good | sed -e 's#^Address = .*#Address = 192.0.2.2/32, 2001:db8::2/128#' \
  -e 's#^DNS = .*#DNS = 2001:db8::53, 192.0.2.53#' -e 's#^AllowedIPs = .*#AllowedIPs = 0.0.0.0/0, ::/0#' \
  -e 's#^Endpoint = .*#Endpoint = [2001:db8::9]:51820#')
eq "v6 on" "$WG_V6" 1
eq "IPv4 resolver first" "${WG_DNS[*]}" "192.0.2.53 2001:db8::53"
accept "long v6 resolver" < <(good | sed -e 's#^Address = .*#Address = 192.0.2.2/32, 2001:db8::2/128#' \
  -e 's#^DNS = .*#DNS = 2001:0DB8:0:0::53#' -e 's#^AllowedIPs = .*#AllowedIPs = 0.0.0.0/0, ::/0#')
eq "v6 resolver as ip prints it" "${WG_DNS[*]}" 2001:db8::53
accept "v6 address without ::/0" < <(good | sed -e 's#^Address = .*#Address = 192.0.2.2/32, 2001:db8::2/128#' \
  -e 's#^DNS = .*#DNS = 192.0.2.53, 2001:db8::53#')
eq "v6 off without ::/0" "$WG_V6 ${WG_DNS[*]}" "0 192.0.2.53"
accept "CRLF" < <(good | sed 's/$/\r/')
accept "BOM" < <(printf '\357\273\277'; good)
accept "lower-case names" < <(good | sed -E 's/^([A-Za-z]+) =/\L\1 =/; s/^\[(.*)\]/[\U\1]/')
accept "PresharedKey and keepalive" < <(good; echo "PresharedKey = $K3"; echo "PersistentKeepalive = 5")
accept "no final newline" < <(printf '%s' "$(good)")

for line in "PostUp = true" "PreUp = true" "PostDown = true" "PreDown = true" "Table = off" \
  "SaveConfig = true" "MTU = 1420" "ListenPort = 51820" "FwMark = 1" "postup=true"; do
  refuse "$line" < <(good | sed "/^Address/a $line")
done
refuse "two peers" < <(good; printf '[Peer]\nPublicKey = %s\n' "$K3")
refuse "two interfaces" < <(good; echo "[Interface]")
refuse "unknown section" < <(good; echo "[Other]")
refuse "no AllowedIPs 0/0" < <(good | sed 's#^AllowedIPs = .*#AllowedIPs = 10.0.0.0/8#')
refuse "AllowedIPs without length" < <(good | sed 's#^AllowedIPs = .*#AllowedIPs = 0.0.0.0/0, 192.0.2.1#')
refuse "DNS host name" < <(good | sed 's#^DNS = .*#DNS = vpn.example.net#')
refuse "DNS search domain" < <(good | sed 's#^DNS = .*#DNS = 192.0.2.53, lan#')
refuse "DNS loopback" < <(good | sed 's#^DNS = .*#DNS = 127.0.0.1#')
ts=100.100
refuse "DNS is Tailscale's" < <(good | sed "s#^DNS = .*#DNS = $ts.$ts#")
refuse "DNS is Tailscale's v6" < <(good | sed 's#^DNS = .*#DNS = 192.0.2.53, fd7a:115c:a1e0:0::53#')
refuse "no v4 address" < <(good | sed 's#^Address = .*#Address = 2001:db8::2/128#')
refuse "only v6 DNS, no v6" < <(good | sed 's#^DNS = .*#DNS = 2001:db8::53#')
for k in PrivateKey PublicKey Endpoint Address DNS AllowedIPs; do
  refuse "no $k" < <(good | sed "/^$k /d")
  refuse "second $k" < <(good | sed "/^$k /p")
done
refuse "PrivateKey in Peer" < <(good | sed '/^PrivateKey/d'; echo "PrivateKey = $K1")
refuse "short key" < <(good | sed "s#^PrivateKey = .*#PrivateKey = ${K1:4}#")
refuse "bad PresharedKey" < <(good; echo "PresharedKey = x$K3")
refuse "key on its own line" < <(good; echo "$K1")
refuse "key as a name" < <(good; echo "$K1 = x")
refuse "key with no equals" < <(good; echo "PrivateKey $K1")
refuse "bad endpoint" < <(good | sed 's#^Endpoint = .*#Endpoint = vpn.example.net#')
refuse "bad port" < <(good | sed 's#^Endpoint = .*#Endpoint = vpn.example.net:70000#')
refuse "bad address" < <(good | sed 's#^Address = .*#Address = 192.0.2.999/32#')
refuse "NUL" < <(good; printf '\0\n')
refuse "over 8 KiB" < <(good; head -c 8200 /dev/zero | tr '\0' '#')
refuse "Address in NET4" < <(good | sed 's#^Address = .*#Address = 10.181.175.2/32#')
refuse "Address in NET6" < <(good | sed 's#^Address = .*#Address = 192.0.2.2/32, fd6f:33b4:8e43::2/64#')
refuse "Address is the placeholder" < <(good | sed 's#^Address = .*#Address = 192.0.2.1/32#')
refuse "DNS in NET4" < <(good | sed 's#^DNS = .*#DNS = 10.181.175.1#')
refuse "DNS in NET6" < <(good | sed 's#^DNS = .*#DNS = 192.0.2.53, fd6f:33b4:8e43::1#')
refuse "DNS is the placeholder" < <(good | sed 's#^DNS = .*#DNS = 192.0.2.1#')
accept "wide and bare addresses" < <(good | sed 's#^Address = .*#Address = 192.0.2.2/24, 2001:DB8:0::2/64, 198.51.100.7#')
eq "one address each, whatever the file says" "${WG_ADDRS[*]}" "192.0.2.2/32 2001:db8::2/128 198.51.100.7/32"
for a in 127.0.0.1 224.0.0.1 239.255.255.250 169.254.1.1; do
  refuse "Address $a" < <(good | sed "s#^Address = .*#Address = $a/32#")
done
for a in ::1 ff02::1 fe80::1; do
  refuse "Address $a" < <(good | sed "s#^Address = .*#Address = 192.0.2.2/32, $a/128#")
done
cg=100.64
accept "resolver in the shared range" < <(good | sed "s#^DNS = .*#DNS = $cg.0.1#")
t "with a warning" grep -q 'warning: a DNS address in 100.64/10' "$T/errors"
: >"$T/errors.quiet"
good >"$W"
t "no warning otherwise" test -z "$(wg_check "$W" 2>&1)"
cg=100.128
good | sed "s#^DNS = .*#DNS = $cg.0.1#" >"$W"
t "none past the range" test -z "$(wg_check "$W" 2>&1)"
f "missing file" wg_check "$T/absent"
f "no key in any error" grep -qF -e "${K1:4:30}" -e "${K2:4:30}" -e "${K3:4:30}" "$T/errors"
t "errors name the line" grep -q 'line [0-9]' "$T/errors"

good >"$W"
out=$(wg_awk setconf "$W")
# shellcheck disable=SC2001  # per line
eq "setconf sections and names" "$(sed 's/ =.*//' <<<"$out" | tr '\n' ' ')" \
  "[Interface] PrivateKey [Peer] PublicKey Endpoint AllowedIPs PersistentKeepalive "

# ---- options that send traffic past the cut-offs
prefs() { # jq filter applied to a clean node's prefs
  jq -c "$1" <<<'{"RunSSH":false,"RunWebClient":false,"AdvertiseRoutes":["0.0.0.0/0","::/0"],
    "AdvertiseServices":null,"AppConnector":{"Advertise":false},"CorpDNS":false}'
}
eq "clean prefs" "$(prefs . | prefs_bypass)" ""
eq "no routes at all" "$(prefs '.AdvertiseRoutes=null' | prefs_bypass)" ""
eq "ssh" "$(prefs '.RunSSH=true' | prefs_bypass)" "Tailscale SSH|set --ssh=false"
eq "subnet route" "$(prefs '.AdvertiseRoutes+=["203.0.113.0/24"]' | prefs_bypass | cut -d'|' -f2)" \
  "set --advertise-routes= --advertise-exit-node"
eq "4via6" "$(prefs '.AdvertiseRoutes=["fd7a:115c:a1e0:b1a:0:7:a01:100/120"]' | prefs_bypass | wc -l)" 1
eq "app connector" "$(prefs '.AppConnector.Advertise=true' | prefs_bypass)" "the app connector|set --advertise-connector=false"
eq "advertised services" "$(prefs '.AdvertiseServices=["svc:x","svc:y"]' | prefs_bypass | cut -d'|' -f2 | tr '\n' ,)" \
  "serve drain svc:x,serve drain svc:y,"
f "prefs without the fields" prefs_bypass <<<'{}'
f "prefs not JSON" prefs_bypass <<<'Logged out.'
f "prefs empty" prefs_bypass <<<''
eq "nothing served" "$(serve_bypass <<<'{}')" ""
for cfg in '{"TCP":{"443":{"HTTPS":true}}}' '{"AllowFunnel":{"a.example.net:443":true}}' \
  '{"Foreground":{"x":{"TCP":{"80":{"HTTP":true}}}}}' '{"Services":{"svc:x":{"Tun":true}}}'; do
  eq "served $cfg" "$(serve_bypass <<<"$cfg")" "serve or funnel|serve reset"
done
f "serve not JSON" serve_bypass <<<'error'
f "serve empty" serve_bypass <<<''

# ---- forward chains that drop, from saved `nft -j list ruleset`
ufw='{"nftables":[{"metainfo":{"version":"1.0.9"}},
 {"table":{"family":"ip","name":"filter"}},
 {"chain":{"family":"ip","table":"filter","name":"ufw-before-forward"}},
 {"chain":{"family":"ip","table":"filter","name":"FORWARD","type":"filter","hook":"forward","prio":0,"policy":"drop"}},
 {"chain":{"family":"ip","table":"filter","name":"INPUT","type":"filter","hook":"input","prio":0,"policy":"drop"}}]}'
docker='{"nftables":[{"chain":{"family":"ip","table":"nat","name":"DOCKER"}},
 {"chain":{"family":"ip","table":"filter","name":"DOCKER-USER"}},
 {"chain":{"family":"ip","table":"filter","name":"FORWARD","type":"filter","hook":"forward","prio":0,"policy":"drop"}}]}'
fwd='{"nftables":[{"chain":{"family":"inet","table":"firewalld","name":"filter_FORWARD","type":"filter","hook":"forward","prio":10,"policy":"accept"}}]}'
none='{"nftables":[{"metainfo":{"version":"1.0.9"}},
 {"chain":{"family":"inet","table":"filter","name":"forward","type":"filter","hook":"forward","prio":0,"policy":"accept"}},
 {"chain":{"family":"inet","table":"vpnexit","name":"postrouting","type":"nat","hook":"postrouting","prio":100,"policy":"accept"}}]}'
eq "ufw drop" "$(forward_drops <<<"$ufw")" "ip filter FORWARD"
eq "Docker drop" "$(forward_drops <<<"$docker")" "ip filter FORWARD"
eq "firewalld" "$(forward_drops <<<"$fwd")" "inet firewalld filter_FORWARD"
eq "no drop" "$(forward_drops <<<"$none")" ""
t "is ufw" is_ufw <<<"$ufw"
f "Docker is not ufw" is_ufw <<<"$docker"
eq "empty ruleset" "$(forward_drops <<<'{"nftables":[]}')" ""

# ---- vpnexit-net and vpnexit-wg with stubbed commands
S=$T/stub
mkdir -p "$S" "$T/etc" "$T/netns" "$T/proc/net/ipv6/conf/all" "$T/proc/net/ipv6/conf/default"
cat >"$S/stub" <<'STUB'
#!/bin/bash
# logs its argv; the FAIL_AT'th call fails
name=${0##*/}
echo "$name $*" >>"$LOG"
n=$(wc -l <"$LOG")
case "$name $*" in
  *"setconf"*) cat >"$LOG.setconf" ;;
esac
[ "$n" != "${FAIL_AT:-0}" ] || exit 1
case "$name $*" in
  *"rule del"*) exit 2 ;;
  *latest-handshakes*) echo "peer 1" ;;
esac
exit 0
STUB
chmod +x "$S/stub"
for c in ip nft wg sleep ping; do ln -s stub "$S/$c"; done
echo 1 >"$T/proc/net/ipv6/conf/all/forwarding"
echo 0 >"$T/proc/net/ipv6/conf/default/disable_ipv6"
: >"$T/netns/vpnexit"

# run SCRIPT ARG FAIL_AT
run() {
  : >"$T/log"
  rm -rf -- "${T:?}/var"
  mkdir -p "$T/var/root/etc"
  env PATH="$S:$PATH" LOG="$T/log" FAIL_AT="$3" VPNEXIT_LIB="$here/lib.sh" VPNEXIT_ETC="$T/etc" \
    VPNEXIT_VAR="$T/var" VPNEXIT_SHARE="$here" VPNEXIT_NETNS_DIR="$T/netns" VPNEXIT_PROC_SYS="$T/proc" \
    "$here/$1" "$2" >"$T/run.out" 2>&1
}
line() { grep -n -m1 -- "$1" "$T/log" | cut -d: -f1; }

t "net up" run vpnexit-net up 0
t "errors carry the inbound address" grep -q 'sysctl .*net.ipv4.icmp_errors_use_inbound_ifaddr=1' "$T/log"
t "host link up after both nft loads" test "$(line 'link set vpnexit-host up')" -gt "$(line 'host.nft')"
t "ns link up after the unreachable defaults" test "$(line 'link set vpnexit-ns up')" -gt "$(line '-6 route add unreachable default')"
t "both families cut" grep -q -- '-4 rule add priority 5000 iif tailscale0 lookup 100' "$T/log"
eq "placeholder resolver" "$(cat "$T/var/root/etc/resolv.conf")" "nameserver 192.0.2.1"
up=$(line 'link set vpnexit-ns up')
for f in -4 -6; do
  for want in "$f rule add priority 5300 iif wg0 lookup 101" "$f route add blackhole default table 101"; do
    t "before the link is up: $want" test "$(line "$want")" -lt "$up"
  done
done
t "the placeholder goes by table 100" test "$(line '-4 rule add priority 5001 to 192.0.2.1 lookup 100')" -lt "$up"
eq "port for the unit" "$(cat "$T/var/tailscaled.env")" "PORT=41743"
t "lib link" test -L "$T/var/root/lib"
calls=$(wc -l <"$T/log")
first=$(line 'netns add')
t "net down" run vpnexit-net down 0
cleanup=$(cat "$T/log")
eq "a full cleanup" "$(wc -l <<<"$cleanup")" 5
for ((i = first; i <= calls; i++)); do
  if run vpnexit-net up "$i"; then
    no "net up succeeded though call $i failed"
  else
    # everything logged after the failed call: the cleanup, whole, and no more
    eq "cleanup after net up's call $i failed" "$(tail -n +$((i + 1)) "$T/log")" "$cleanup"
  fi
done

echo 0 >"$T/proc/net/ipv6/conf/all/forwarding"
t "net up without IPv6 forwarding" run vpnexit-net up 0
f "no IPv6 way out" grep -q -- '-6 route add default' "$T/log"
t "clients' IPv6 still cut" grep -q -- '-6 route add unreachable default' "$T/log"
t "said once" test "$(grep -c 'IPv4 only' "$T/run.out")" = 1
echo 1 >"$T/proc/net/ipv6/conf/all/forwarding"

f "wg up with no wg.conf" run vpnexit-wg up 0
good >"$T/etc/wg.conf"
t "wg up" run vpnexit-wg up 0
eq "resolv.conf is the VPN's" "$(cat "$T/var/root/etc/resolv.conf")" "nameserver 192.0.2.53"
t "unreachable behind the resolver route" test "$(line 'route replace unreachable 192.0.2.53/32')" -lt "$(line 'route replace 192.0.2.53/32 dev wg0')"
t "the private key reached wg by the pipe" grep -qF "$K1" "$T/log.setconf"
f "no key in any argv" grep -qF -e "${K1:4:30}" -e "${K2:4:30}" "$T/log"
f "no key in the output" grep -qF -e "${K1:4:30}" "$T/run.out"
setconf=$(line 'setconf')
for want in 'rule del priority 5001' 'rule del priority 5301' 'rule add priority 5001 to 192.0.2.1 lookup 100' \
  'rule add priority 5001 to 192.0.2.53 lookup 100' 'rule add priority 5301 from 192.0.2.2 lookup 100'; do
  # ahead of wg setconf, which is what fails when a name does not resolve
  t "wg up: $want" test "$(line "$want")" -lt "$setconf"
done
last=$(line 'route replace 192.0.2.53/32')
first=$(line 'link add vpnexit-wg0')
t "wg down" run vpnexit-wg down 0
cleanup=$(cat "$T/log")
eq "a full wg cleanup" "$(wc -l <<<"$cleanup")" 3
f "wg down keeps the rules" grep -q 'rule' "$T/log"
run vpnexit-wg up 0
cp "$T/log" "$T/whole"
for ((i = first; i <= last; i++)); do
  # a failing `rule del` is how the loop over a priority ends
  [[ $(sed -n "${i}p" "$T/whole") != *"rule del"* ]] || continue
  if run vpnexit-wg up "$i"; then
    no "wg up succeeded though call $i failed"
  else
    eq "cleanup after wg up's call $i failed" "$(tail -n +$((i + 1)) "$T/log")" "$cleanup"
  fi
done

# ---- vpnexit-import's refusals
printf '#!/bin/sh\necho 0\n' >"$S/id"
chmod +x "$S/id"
ln -s stub "$S/systemctl"
ln -s "$T/etc/wg.conf" "$T/link-to-live"
ln "$T/etc/wg.conf" "$T/hardlink-to-live"
good >"$T/other.conf"
ln -s "$T/other.conf" "$T/link-to-other"
sum=$(sha256sum <"$T/etc/wg.conf")
for file in "$T/etc/wg.conf" "$T/link-to-live" "$T/hardlink-to-live" "$T/link-to-other"; do
  f "import of ${file##*/}" run vpnexit-import "$file" 0
  t "says how to apply an edit (${file##*/})" grep -q 'systemctl restart vpnexit-wg' "$T/run.out"
  eq "nothing run for ${file##*/}" "$(wc -l <"$T/log")" 0
done
eq "live config untouched" "$(sha256sum <"$T/etc/wg.conf")" "$sum"
t "the other file is kept" test -f "$T/other.conf"

# ---- vpnexit-status, everything it reads stubbed
H=$T/healthy
mkdir -p "$H/bin" "$H/proc/7/root/etc"
printf 'nameserver 192.0.2.53\n' >"$H/proc/7/root/etc/resolv.conf"
cat >"$H/bin/stub" <<'STUB'
#!/bin/bash
name=${0##*/}
echo "$name $*" >>"$H/log"
case "$name $*" in
  id*) echo 0 ;;
  systemctl*) echo 7 ;;
  *"debug prefs") cat "$H/prefs" ;;
  *"serve status --json") cat "$H/serve" ;;
  *"status --json") cat "$H/status" ;;
  *"wg show wg0 endpoints") echo "peer 198.51.100.9:51820" ;;
  *"wg show wg0 latest-handshakes") echo "peer $(date +%s)" ;;
  *"wg show wg0 transfer") echo "peer 1 2" ;;
  *"-4 rule show") cat "$H/rule4" ;;
  *"-6 rule show") cat "$H/rule6" ;;
  *"route show table 100") echo "unreachable default metric 4096" ;;
  *"-4 route show table 101") cat "$H/table4" ;;
  *"-6 route show table 101") cat "$H/table6" ;;
  *"route show type unreachable"*) echo "unreachable 192.0.2.53 metric 4096" ;;
  *"chain inet vpnexitns forward") cat "$H/forward" ;;
  *"chain inet vpnexitns output") cat "$H/output" ;;
esac
STUB
chmod +x "$H/bin/stub"
for c in id ip systemctl tailscale nsenter; do ln -s stub "$H/bin/$c"; done
healthy() {
  echo '{"BackendState":"Running","Self":{"HostName":"n","TailscaleIPs":[],"ExitNodeOption":true}}' >"$H/status"
  prefs . >"$H/prefs"
  echo '{}' >"$H/serve"
  # as `ip` and `nft list` print them
  printf '0:\tfrom all lookup local\n5000:\tfrom all iif tailscale0 [detached] lookup 100\n' >"$H/rule6"
  printf '5001:\tfrom all to 192.0.2.53 lookup 100\n' >>"$H/rule4.new"
  {
    printf '0:\tfrom all lookup local\n5000:\tfrom all iif tailscale0 [detached] lookup 100\n'
    printf '5001:\tfrom all to 192.0.2.1 lookup 100\n5001:\tfrom all to 192.0.2.53 lookup 100\n'
    printf '5270:\tfrom all lookup 52\n5300:\tfrom all iif wg0 lookup 101\n5301:\tfrom 192.0.2.2 lookup 100\n'
  } >"$H/rule4"
  printf '5300:\tfrom all iif wg0 lookup 101\n' >>"$H/rule6"
  echo 'blackhole default ' >"$H/table4"
  echo 'blackhole default dev lo metric 1024 pref medium' >"$H/table6"
  cat >"$H/forward" <<'NFT'
table inet vpnexitns {
	chain forward {
		type filter hook forward priority filter; policy drop;
		iifname "tailscale0" oifname != "wg0" drop comment "kill switch"
		iifname "wg0" oifname != "tailscale0" drop
		ct state established,related accept
		iifname "tailscale0" oifname "wg0" accept
	}
}
NFT
  cat >"$H/output" <<'NFT'
table inet vpnexitns {
	chain output {
		type filter hook output priority filter; policy accept;
		oifname "vpnexit-ns" meta l4proto { tcp, udp } th dport 53 drop comment "client DNS never uses the host line"
		oifname "vpnexit-ns" ct mark & 0x01000000 != 0x00000000 accept comment "a flow of the host link"
		oifname "vpnexit-ns" counter packets 3 bytes 180 drop comment "nothing else by the host link"
	}
}
NFT
}
# shellcheck disable=SC2120  # given --public through t
status() {
  env PATH="$H/bin:$PATH" H="$H" VPNEXIT_LIB="$here/lib.sh" VPNEXIT_ETC="$T/etc" VPNEXIT_PROC="$H/proc" \
    VPNEXIT_PROC_SYS="$T/proc" "$here/vpnexit-status" "$@"
}
# says NAME WANTED-EXIT PATTERN
says() {
  local rc=0 out
  # shellcheck disable=SC2119
  out=$(status 2>&1) || rc=$?
  if [ "$rc" = "$2" ] && grep -qE -- "$3" <<<"$out"; then ok; else no "status $1: exit $rc: $out"; fi
}
healthy
says "healthy" 0 '^VPN EXIT OK$'
says "healthy, the DNS line" 0 '^client DNS held to the VPN$'
t "status asks no third party" test "$(grep -c nsenter "$H/log")" = 0
t "--public" status --public
t "--public looks up inside tailscaled's view" grep -q 'nsenter -t 7 --mount --net --root --wd=/ /usr/bin/curl .*--interface wg0' "$H/log"
prefs '.RunSSH=true' >"$H/prefs"
says "ssh on" 1 'Tailscale SSH is on.*set --ssh=false'
healthy
echo '{"TCP":{"443":{"HTTPS":true}}}' >"$H/serve"
says "serve on" 1 'serve or funnel is on.*serve reset'
healthy
: >"$H/prefs"
says "prefs unreadable" 1 'CANNOT READ'
healthy
echo nonsense >"$H/serve"
says "serve unreadable" 1 'CANNOT READ'
healthy
sed -i 's/"ExitNodeOption":true/"ExitNodeOption":false/' "$H/status"
says "not approved" 1 'not approved as an exit node yet'
# each cut-off broken on its own is named
# broken NAME PATTERN FILE SED-PROGRAM
broken() {
  healthy
  sed -i -E "$4" "$H/$3"
  says "$1" 1 "$2"
}
broken "no port 53 drop" 'FIREWALL MISSING: the port 53 drop' output '/dport 53/d'
broken "no final drop" "FIREWALL MISSING: the output chain's final drop" output '/nothing else/d'
broken "a rule after the final drop" "the output chain's final drop" output '/nothing else/a oifname "x" accept'
broken "narrowed final drop" "the output chain's final drop" output 's/counter packets/meta l4proto icmp counter packets/'
broken "no forward policy" "forward chain's drop policy" forward 's/policy drop/policy accept/'
broken "no tailscale0 drop" 'FIREWALL MISSING: the tailscale0 drop' forward '/kill switch/d'
broken "narrowed tailscale0 drop" 'the tailscale0 drop' forward 's/drop comment "kill switch"/meta l4proto tcp drop comment "kill switch"/'
broken "no wg0 drop" 'FIREWALL MISSING: the wg0 drop' forward '/iifname "wg0"/d'
broken "no rule 5000" 'ROUTING MISSING: rule 5000 \(IPv4\)' rule4 '/^5000/d'
broken "rule 5000 to another table" 'rule 5000 \(IPv6\)' rule6 's/lookup 100$/lookup 1000/'
broken "no rule 5001" 'ROUTING MISSING: rule 5001 to 192.0.2.53' rule4 '/to 192.0.2.53/d'
broken "rule 5001 names it too" 'client DNS WRONG' rule4 '/to 192.0.2.53/d'
broken "no rule 5300" 'ROUTING MISSING: rule 5300 \(IPv4\)' rule4 '/^5300/d'
broken "no rule 5300 v6" 'ROUTING MISSING: rule 5300 \(IPv6\)' rule6 '/^5300/d'
broken "narrowed rule 5300" 'rule 5300 \(IPv4\)' rule4 's/iif wg0 lookup 101/iif wg0 ipproto tcp lookup 101/'
broken "no blackhole" "table 101's blackhole \(IPv4\)" table4 'd'
broken "unreachable instead" "table 101's blackhole \(IPv4\)" table4 's/blackhole/unreachable/'
broken "a way out of table 101" "table 101's blackhole \(IPv6\)" table6 'a default via fd00::1 dev vpnexit-ns'
broken "no rule 5301" 'ROUTING MISSING: rule 5301 from 192.0.2.2' rule4 '/^5301/d'

# words of others: a control character in the name, and no address in the answer
healthy
sed -i 's/"HostName":"n"/"HostName":"n\\u001b]0;x\\u0007"/' "$H/status"
# shellcheck disable=SC2119
status >"$T/said" 2>&1 || true
f "no control characters from the control server" grep -q "$(printf '\033')" "$T/said"
healthy
printf '#!/bin/sh\nprintf "<h1>no\\033[2J"\n' >"$H/nsenter.out"
rm -f "$H/bin/nsenter"
cp "$H/nsenter.out" "$H/bin/nsenter"
chmod +x "$H/bin/nsenter"
status --public >"$T/said" 2>&1 || true
t "an answer that is no address is not printed" grep -q '^public     IPv4 via wg0: none$' "$T/said"
printf '#!/bin/sh\necho 198.51.100.7\n' >"$H/bin/nsenter"
status --public >"$T/said" 2>&1 || true
t "an address is" grep -q '^public     IPv4 via wg0: 198.51.100.7$' "$T/said"

# ---- vpnexit-import, with stubs
M=$T/imp
mkdir -p "$M/bin"
cat >"$M/bin/stub" <<'STUB'
#!/bin/bash
case "${0##*/} $*" in
  id*) echo 0 ;;
  systemctl*)
    n=$(($(cat "$M/n" 2>/dev/null || echo 0) + 1))
    echo "$n" >"$M/n"
    # the hook runs once, during the first wait
    if [ "$n" = 1 ] && [ -n "${HOOK:-}" ]; then eval "$HOOK"; fi
    ;;
  *latest-handshakes*) echo "peer ${HS:-1}" ;;
esac
exit 0
STUB
chmod +x "$M/bin/stub"
for c in id ip systemctl sleep; do ln -s stub "$M/bin/$c"; done
OLD=.wg.conf.before-import
# imp FILE: a fresh config dir holding the old config
fresh() {
  rm -rf -- "${M:?}/etc" "${M:?}/n" "${M:?}/d" "${M:?}/e" "${M:?}/v"
  mkdir -p "$M/etc" "$M/d"
  good >"$M/etc/wg.conf"
  good | sed 's/^DNS = .*/DNS = 192.0.2.54/' >"$M/d/x.conf"
  sum=$(sha256sum <"$M/etc/wg.conf")
}
imp() {
  env PATH="${IMP_PATH:-}$M/bin:$PATH" M="$M" VPNEXIT_LIB="$here/lib.sh" VPNEXIT_ETC="$M/etc" "$here/vpnexit-import" "$@"
}
restored() { [ "$(sha256sum <"$M/etc/wg.conf")" = "$sum" ]; }
# nothing of the import's own stays behind
tidy() { [ "$(ls -A "$M/etc")" = wg.conf ]; }

fresh
t "import" imp "$M/d/x.conf"
f "and the file is gone" test -e "$M/d/x.conf"
t "tidy" tidy

fresh
mkdir "$M/v"
echo precious >"$M/v/x.conf"
# shellcheck disable=SC2016  # expanded by the stub
HOOK='mv "$M/d" "$M/e"; ln -s "$M/v" "$M/d"' t "import with the directory swapped" imp "$M/d/x.conf"
cp "$T/out" "$T/said"
t "the other directory's file survives" test -f "$M/v/x.conf"
f "the file that was read is deleted" test -e "$M/e/x.conf"
t "the message keeps the path as typed" grep -qF "$M/d/x.conf deleted." "$T/said"

fresh
cd "$M/d"
t "a relative name" imp x.conf
cd "$here"

fresh
HS=0 f "a config that does not connect" imp "$M/d/x.conf"
t "old one back" restored
t "file kept" test -f "$M/d/x.conf"
t "tidy after a rollback" tidy

fresh
# shellcheck disable=SC2016
HOOK='kill -TERM $PPID' f "TERM during the wait" imp "$M/d/x.conf"
t "old one back after TERM" restored
t "tidy after TERM" tidy

fresh
mkdir -p "$M/mv"
# shellcheck disable=SC2016
printf '#!/bin/sh\n%s "$@" || exit 1\ncase "$2" in */wg.conf) [ -e "$M/hit" ] || { : >"$M/hit"; kill -TERM $PPID; } ;; esac\n' "$(command -v mv)" >"$M/mv/mv"
chmod +x "$M/mv/mv"
IMP_PATH="$M/mv:" f "TERM right after the mv" imp "$M/d/x.conf"
t "the signal was sent" test -e "$M/hit"
t "old one back" restored
t "tidy" tidy

fresh
rc=0
HS=0 imp "$M/d/x.conf" >"$T/out" 2>&- || rc=$?
eq "stderr closed: exit" "$rc" 1
t "stderr closed: old one back" restored
eq "stderr closed: restarted again after the restore" "$(cat "$M/n")" 2

fresh
# a reader that goes away: the terminal of a dropped session
{ HS=0 imp "$M/d/x.conf" 2>&1 || true; } | true
t "closed pipe: old one back" restored

fresh
cp "$M/etc/wg.conf" "$M/etc/$OLD"
f "after an interrupted import" imp "$M/d/x.conf"
cp "$T/out" "$T/said"
t "says so" grep -q "an earlier import was interrupted" "$T/said"
t "and how to go back" grep -q "sudo mv $M/etc/$OLD " "$T/said"
t "the kept copy stays" test -f "$M/etc/$OLD"
t "the file stays" test -f "$M/d/x.conf"

fresh
exec 8<"$M/etc"
flock -n 8
f "a second import at once" imp "$M/d/x.conf"
cp "$T/out" "$T/said"
t "says another is running" grep -q 'another vpnexit-import is running' "$T/said"
exec 8<&-

# ---- uninstall.sh, every command that could change something stubbed
U=$T/un
mkdir -p "$U"
cat >"$U/stub" <<'STUB'
#!/bin/bash
echo "${0##*/} $*" >>"$U/log"
case "${0##*/} $*" in
  id*) echo 0 ;;
  "systemctl is-active vpnexit-tailscaled.service") echo "${ACTIVE:-inactive}" ;;
  "systemctl is-active"*) echo inactive; exit 3 ;;
esac
exit 0
STUB
chmod +x "$U/stub"
for c in id systemctl nft ip rm; do ln -s stub "$U/$c"; done
: >"$U/log"
ACTIVE=active f "uninstall with a unit still active" env PATH="$U:$PATH" U="$U" "$here/uninstall.sh" --purge
f "deletes nothing" grep -qE '^(rm|nft|ip) ' "$U/log"

# ---- install.sh's route and forwarding checks
if [ -d /run/systemd/system ] && [ -x /usr/sbin/tailscaled ]; then
  I=$T/inst
  mkdir -p "$I/bin" "$I/proc/net/ipv4" "$I/proc/net/ipv6/conf/all" "$I/proc/net/ipv6/conf/default"
  cat >"$I/bin/stub" <<'STUB'
#!/bin/bash
case "${0##*/} $*" in
  id*) echo 0 ;;
  "ip -j"*) [ -z "${IP_FAILS:-}" ] || exit 1
    case $2 in
      -4) echo "[{\"dst\":\"default\"},{\"dst\":\"0.0.0.0/1\"},{\"dst\":\"128.0.0.0/1\"}${EXTRA:-}]" ;;
      *) echo '[{"dst":"default"},{"dst":"::/1"},{"dst":"8000::/1"}]' ;;
    esac ;;
  "ip link show"* | "nft list table"*) exit 1 ;;
esac
STUB
  chmod +x "$I/bin/stub"
  for c in id ip nft wg ss jqx nsenter tailscaled tailscale curl; do ln -s stub "$I/bin/$c"; done
  echo 1 >"$I/proc/net/ipv4/ip_forward"
  # icheck: install.sh's check() alone, which writes nothing
  icheck() {
    # shellcheck disable=SC2016  # expanded by the inner bash
    env PATH="$I/bin:$PATH" VPNEXIT_ETC="$I/etc" VPNEXIT_SHARE="$I/share" VPNEXIT_NETNS_DIR="$I/netns" \
      VPNEXIT_PROC_SYS="$I/proc" bash -c '. "$1/install.sh"; UNITDIR="$2"; check' _ "$here" "$I/units"
  }
  t "the /1 routes of a full-tunnel VPN are ignored" icheck
  EXTRA=',{"dst":"10.0.0.0/8"}' f "a route over NET4" icheck
  IP_FAILS=1 f "ip failing fails the check" icheck
  cp "$T/out" "$T/said"
  t "and says so" grep -q 'cannot read the IPv4 routes' "$T/said"
  echo 0 >"$I/proc/net/ipv4/ip_forward"
  f "forwarding off" icheck
  cp "$T/out" "$T/said"
  t "the fix works for a normal user" grep -q '| sudo tee .* && sudo sysctl -p' "$T/said"
else
  echo "skipped: install.sh checks need systemd and /usr/sbin/tailscaled"
fi

echo "passed $passed, failed $failed"
[ "$failed" = 0 ]
