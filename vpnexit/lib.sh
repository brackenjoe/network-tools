# shellcheck shell=bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Joe Fernandez
# Shared by the vpnexit commands and install.sh. Sourced, never run.
# shellcheck disable=SC2034  # the variables are read by the scripts

# The overrides are for test/unit.sh. systemd and sudo start with a clean environment.
ETC="${VPNEXIT_ETC:-/etc/vpnexit}"
VAR="${VPNEXIT_VAR:-/var/lib/vpnexit}"
SHARE="${VPNEXIT_SHARE:-/usr/local/lib/vpnexit}"
RUN_NETNS="${VPNEXIT_NETNS_DIR:-/run/netns}"
PROC_SYS="${VPNEXIT_PROC_SYS:-/proc/sys}"
PROC="${VPNEXIT_PROC:-/proc}"
CONF="$ETC/vpnexit.conf"
WGCONF="$ETC/wg.conf"
ROOT="$VAR/root"
NS=vpnexit
VETH_HOST=vpnexit-host
VETH_NS=vpnexit-ns
WG_TMP=vpnexit-wg0
SOCK=/run/vpnexit/tailscaled.sock
# answers nothing (documentation range); used until the VPN's resolver is known
PLACEHOLDER_DNS=192.0.2.1
# marks our unreachable routes to the resolvers, which outlive wg0
ROUTE_PROTO=186

die() { echo "$*" >&2; exit 1; }

# ---- addresses -------------------------------------------------------------

# Prints a dotted quad as a number. No leading zeros: they read as octal.
ip4_int() {
  local re='^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$' i n=0
  [[ $1 =~ $re ]] || return 1
  for i in 1 2 3 4; do
    ((BASH_REMATCH[i] <= 255)) || return 1
    n=$((n * 256 + BASH_REMATCH[i]))
  done
  echo "$n"
}

int_ip4() { echo "$(($1 >> 24 & 255)).$(($1 >> 16 & 255)).$(($1 >> 8 & 255)).$(($1 & 255))"; }

# Prints an IPv6 address as 32 hex digits. No zone, no embedded IPv4.
ip6_hex() {
  local a=${1,,} head tail="" g out="" short=0
  local -a h=() t=()
  [[ $a =~ ^[0-9a-f:]+$ ]] || return 1
  if [[ $a == *::* ]]; then
    short=1
    head=${a%%::*}
    tail=${a#*::}
    [[ $tail != *::* && $tail != :* && $head != *: ]] || return 1
  else
    head=$a
  fi
  [[ $head != :* && $head != *: && $tail != *: ]] || return 1
  IFS=: read -ra h <<<"$head"
  IFS=: read -ra t <<<"$tail"
  local n=$((${#h[@]} + ${#t[@]}))
  if ((short)); then ((n <= 7)) || return 1; else ((n == 8)) || return 1; fi
  for g in "${h[@]}"; do
    ((${#g} >= 1 && ${#g} <= 4)) || return 1
    printf -v g '%04x' "0x$g"
    out+=$g
  done
  for ((; n < 8; n++)); do out+=0000; done
  for g in "${t[@]}"; do
    ((${#g} >= 1 && ${#g} <= 4)) || return 1
    printf -v g '%04x' "0x$g"
    out+=$g
  done
  echo "$out"
}

# 32 hex digits to the usual short form
ip6_text() {
  local hex=$1 i best=-1 bestn=1 run=-1 n=0 out=""
  local -a g=()
  for ((i = 0; i < 8; i++)); do
    g[i]=$(printf '%x' "0x${hex:i*4:4}")
    if [ "${g[i]}" = 0 ]; then
      ((run >= 0)) || { run=$i; n=0; }
      n=$((n + 1))
      if ((n > bestn)); then best=$run bestn=$n; fi
    else
      run=-1
    fi
  done
  for ((i = 0; i < 8; i++)); do
    if ((i == best)); then
      out+="::"
      i=$((i + bestn - 1))
    else
      [[ -z $out || $out == *: ]] || out+=":"
      out+=${g[i]}
    fi
  done
  echo "$out"
}

# addr[/len] addr[/len], same family: do they share any address?
cidr_overlap() {
  local a=${1%/*} b=${2%/*} al bl len full=32
  [[ $a == *:* ]] && full=128
  al=$full bl=$full
  [[ $1 == */* ]] && al=${1#*/}
  [[ $2 == */* ]] && bl=${2#*/}
  len=$((al < bl ? al : bl))
  if ((full == 32)); then
    local x y
    x=$(ip4_int "$a") && y=$(ip4_int "$b") || return 1
    ((x >> (32 - len) == y >> (32 - len)))
  else
    local x y n r
    x=$(ip6_hex "$a") && y=$(ip6_hex "$b") || return 1
    n=$((len / 4)) r=$((len % 4))
    [ "${x:0:n}" = "${y:0:n}" ] || return 1
    ((r == 0)) || (((16#${x:n:1} >> (4 - r)) == (16#${y:n:1} >> (4 - r))))
  fi
}

# ---- policy rules ----------------------------------------------------------

# Ours: 5000 client traffic and 5001 the resolvers, ahead of Tailscale's (5210
# to 5270); 5300 what arrives on wg0 and 5301 what carries a tunnel address,
# behind its table 52 and outside 5200 to 5299, where tailscaled takes a deleted
# rule for one of its own. Only our priorities are ever removed.

# Every rule at one priority, in the namespace: family, priority.
rules_del() {
  local i
  for ((i = 0; i < 64; i++)); do
    ip -n "$NS" "$1" rule del priority "$2" 2>/dev/null || return 0
  done
  echo "cannot clear the rules at priority $2" >&2
  return 1
}

# ---- vpnexit.conf ----------------------------------------------------------

conf_net4() {
  local v=$1 n a b
  [[ $v == */30 ]] || return 1
  n=$(ip4_int "${v%/30}") || return 1
  a=$((n >> 24)) b=$((n >> 16 & 255))
  # RFC 1918, by number
  ((a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168))) || return 1
  ((n % 4 == 0)) || return 1
  HOST4=$(int_ip4 $((n + 1)))
  NS4=$(int_ip4 $((n + 2)))
}

conf_net6() {
  local v=$1 h last
  [[ $v == */126 ]] || return 1
  h=$(ip6_hex "${v%/126}") || return 1
  [ "${h:0:2}" = fd ] || return 1
  last=$((16#${h:31:1}))
  ((last % 4 == 0)) || return 1
  HOST6=$(ip6_text "${h:0:31}$(printf '%x' $((last + 1)))")
  NS6=$(ip6_text "${h:0:31}$(printf '%x' $((last + 2)))")
}

# Parsed, never sourced. An absent file or key means the default; anything
# unknown, repeated or out of range refuses, naming the line and not the value.
conf_load() {
  local file=${1:-$CONF} line key val n=0 seen=" "
  PORT=41743
  NET4=10.181.175.0/30
  NET6=fd6f:33b4:8e43::/126
  MTU=1420
  if [ -e "$file" ]; then
    [ -r "$file" ] || { echo "cannot read $file" >&2; return 1; }
    while IFS= read -r line || [ -n "$line" ]; do
      n=$((n + 1))
      line=${line%$'\r'}
      line="${line#"${line%%[![:space:]]*}"}"
      line="${line%"${line##*[![:space:]]}"}"
      [[ -z $line || $line == '#'* ]] && continue
      [[ $line =~ ^([A-Z0-9]+)=(.*)$ ]] || { echo "$file line $n: not KEY=value" >&2; return 1; }
      key=${BASH_REMATCH[1]} val=${BASH_REMATCH[2]}
      case $key in
        PORT | NET4 | NET6 | MTU) ;;
        *) echo "$file line $n: unknown key" >&2; return 1 ;;
      esac
      [[ $seen != *" $key "* ]] || { echo "$file line $n: second $key" >&2; return 1; }
      seen+="$key "
      case $key in
        PORT)
          if ! [[ $val =~ ^[1-9][0-9]{3,4}$ ]] || ((val < 1024 || val > 65535)); then
            echo "$file line $n: PORT must be 1024 to 65535" >&2
            return 1
          fi
          # the host's own tailscaled; ours would be forwarded its flows
          if [ "$val" = 41641 ]; then
            echo "$file line $n: PORT 41641 is the host's own Tailscale port" >&2
            return 1
          fi
          PORT=$val
          ;;
        MTU)
          if ! [[ $val =~ ^[1-9][0-9]{3}$ ]] || ((val < 1280 || val > 1500)); then
            echo "$file line $n: MTU must be 1280 to 1500" >&2
            return 1
          fi
          MTU=$val
          ;;
        NET4) NET4=$val ;;
        NET6) NET6=$val ;;
      esac
    done <"$file"
  fi
  conf_net4 "$NET4" || { echo "$file: NET4 must be an RFC 1918 network /30" >&2; return 1; }
  conf_net6 "$NET6" || { echo "$file: NET6 must be an fd00::/8 network /126" >&2; return 1; }
}

# Does the host forward IPv6? If not, the node's own traffic goes by IPv4 only.
host6_ok() {
  [ -e "$PROC_SYS/net/ipv6" ] &&
    [ "$(cat "$PROC_SYS/net/ipv6/conf/all/forwarding")" = 1 ] &&
    [ "$(cat "$PROC_SYS/net/ipv6/conf/default/disable_ipv6")" = 0 ]
}

# ---- what tailscaled would send itself -------------------------------------

# These make tailscaled open connections of its own for a tailnet peer, which
# neither cut-off sees. Both print "what|tailscale command that turns it off"
# for each one that is on, and fail on input they do not understand.
# stdin: `tailscale debug prefs`
prefs_bypass() {
  # -s: no input at all must fail too
  jq -rs 'if length == 1 and (.[0] | has("RunSSH") and has("AdvertiseRoutes") and has("AppConnector"))
      then .[0] else error("not prefs") end
    | (if .RunSSH then "Tailscale SSH|set --ssh=false" else empty end),
      (if (.AdvertiseRoutes // []) - ["0.0.0.0/0", "::/0"] != []
        then "a subnet or 4via6 route|set --advertise-routes= --advertise-exit-node" else empty end),
      (if .AppConnector.Advertise then "the app connector|set --advertise-connector=false" else empty end),
      ((.AdvertiseServices // [])[] | "an advertised service|serve drain \(.)")'
}

# stdin: `tailscale serve status --json`, {} when nothing is served
serve_bypass() {
  jq -rs 'if length == 1 and (.[0] | type) == "object" then .[0] else error("not a serve config") end
    | if [.. | scalars | select(. != null and . != false and . != "")] != []
      then "serve or funnel|serve reset" else empty end'
}

# ---- the WireGuard file ----------------------------------------------------

# One pass in awk, so the keys never sit in a shell variable. Mode "check"
# prints what is not secret; mode "setconf" prints what `wg setconf` takes,
# keys included, and must only ever feed a pipe.
wg_awk() {
  LC_ALL=C awk -v mode="$1" '
    function fail(msg) { print "wg config: " msg > "/dev/stderr"; bad = 1; exit 1 }
    function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
    function iskey(s) { return length(s) == 44 && s ~ /^[A-Za-z0-9+\/]+[AEIMQUYcgkosw048]=$/ }
    BEGIN {
      split("PrivateKey PublicKey PresharedKey Endpoint Address DNS AllowedIPs PersistentKeepalive", names, " ")
      for (i in names) { proper[tolower(names[i])] = names[i]; home[tolower(names[i])] = "peer" }
      home["privatekey"] = home["address"] = home["dns"] = "interface"
      split("PreUp PostUp PreDown PostDown Table SaveConfig", names, " ")
      for (i in names) banned[tolower(names[i])] = names[i]
    }
    {
      if (NR == 1) sub(/^\357\273\277/, "")
      sub(/\r$/, ""); sub(/#.*/, ""); $0 = trim($0)
      if ($0 == "") next
      at = "line " NR ": "
      if ($0 ~ /^\[/) {
        section = tolower($0)
        if (section == "[interface]") interfaces++
        else if (section == "[peer]") peers++
        else fail(at "unknown section")
        if (interfaces > 1) fail(at "second [Interface]")
        if (peers > 1) fail(at "second [Peer]")
        section = substr(section, 2, length(section) - 2)
        next
      }
      eq = index($0, "=")
      if (!eq) fail(at "not Name = value")
      name = tolower(trim(substr($0, 1, eq - 1))); val = trim(substr($0, eq + 1))
      # an unknown name is never printed: it may be a key pasted on its own
      if (name in banned) fail(at banned[name] " is not allowed")
      if (name == "mtu") fail(at "MTU is not allowed here; set MTU in vpnexit.conf")
      if (!(name in proper)) fail(at "a field that is not allowed")
      if (section != home[name]) fail(at proper[name] " belongs in [" (home[name] == "peer" ? "Peer" : "Interface") "]")
      if (name in seen) fail(at "second " proper[name])
      if (val == "") fail(at proper[name] " is empty")
      seen[name] = NR
      if (name == "privatekey" || name == "publickey" || name == "presharedkey") {
        if (!iskey(val)) fail(at proper[name] " is not a WireGuard key")
        key[name] = val
      } else if (name == "persistentkeepalive") {
        if (val != "off" && (val !~ /^[0-9]+$/ || val + 0 > 65535)) fail(at "bad PersistentKeepalive")
      } else if (name == "endpoint") {
        if (val !~ /^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9._-]+):[0-9]+$/) fail(at "Endpoint must be host:port")
        port = val; sub(/.*:/, "", port)
        if (port + 0 < 1 || port + 0 > 65535) fail(at "Endpoint port out of range")
        endpoint = val
      } else {
        count = split(val, item, ",")
        for (i = 1; i <= count; i++) {
          v = trim(item[i])
          if (v !~ /^[0-9A-Fa-f.:\/]+$/) fail(at (name == "dns" ? "DNS entries must be IP addresses" : "bad " proper[name]))
          list[name] = list[name] (list[name] == "" ? "" : ",") v
          if (mode == "check") out = out name " " NR " " v "\n"
        }
      }
    }
    END {
      if (bad) exit 1
      if (interfaces != 1) fail("needs one [Interface]")
      if (peers != 1) fail("needs one [Peer]")
      n = split("privatekey publickey endpoint address dns allowedips", need, " ")
      for (i = 1; i <= n; i++) if (!(need[i] in seen)) fail("no " proper[need[i]] " line")
      if (mode == "check") { printf "%s", out; print "endpoint " seen["endpoint"] " " endpoint; exit 0 }
      print "[Interface]"
      print "PrivateKey = " key["privatekey"]
      print "[Peer]"
      print "PublicKey = " key["publickey"]
      if ("presharedkey" in key) print "PresharedKey = " key["presharedkey"]
      print "Endpoint = " endpoint
      print "AllowedIPs = " list["allowedips"]
      print "PersistentKeepalive = 25"
    }' "$2"
}

# Is this an address a resolver can have? Tailscale's own service address is
# refused: tailscaled would then use its own resolvers, over HTTPS, past wg0.
dns_usable() {
  local n h
  if [[ $1 == *:* ]]; then
    h=$(ip6_hex "$1") || return 1
    case $h in
      00000000000000000000000000000000 | 00000000000000000000000000000001) return 1 ;;
      00000000000000000000ffff* | ff* | fe[89ab]*) return 1 ;;
      fd7a115ca1e000000000000000000053) return 1 ;;
    esac
  else
    n=$(ip4_int "$1") || return 1
    ((n >> 24 != 0 && n >> 24 != 127 && n >> 24 < 224 && n >> 16 != 169 * 256 + 254)) || return 1
    ((n != (100 << 24 | 100 << 16 | 100 << 8 | 100))) || return 1
  fi
}

# addr[/len]; $2 = "need-len" to insist on the /len
cidr_ok() {
  local a=${1%/*} len="" max=32
  [[ $1 == */* ]] && len=${1#*/}
  if [[ $a == *:* ]]; then
    ip6_hex "$a" >/dev/null || return 1
    max=128
  else
    ip4_int "$a" >/dev/null || return 1
  fi
  [ -z "$len" ] || { [[ $len =~ ^(0|[1-9][0-9]{0,2})$ ]] && ((len <= max)); } || return 1
  [ "${2:-}" != need-len ] || [ -n "$len" ]
}

# Loopback, multicast or link-local: nothing a tunnel interface can carry.
addr_local_only() {
  local n h
  if [[ $1 == *:* ]]; then
    h=$(ip6_hex "$1") || return 1
    [[ $h == 00000000000000000000000000000001 || $h == ff* || $h == fe[89ab]* ]]
  else
    n=$(ip4_int "$1") || return 1
    ((n >> 24 == 127 || (n >> 28) == 14 || n >> 16 == 169 * 256 + 254))
  fi
}

# The range for shared address space, which Tailscale uses itself.
addr_cgnat() {
  local n
  [[ $1 != *:* ]] && n=$(ip4_int "$1") && ((n >> 22 == (100 << 2 | 1)))
}

# May the file use this address? Not one of the private link's, nor the
# placeholder: either would take a route away from what it is for.
addr_free() {
  local len=32
  [[ $1 != *:* ]] || len=128
  if [ "$len" = 32 ]; then
    [ "$1" != "$PLACEHOLDER_DNS" ] && ! cidr_overlap "$1/32" "$NET4"
  else
    ! cidr_overlap "$1/128" "$NET6"
  fi
}

# The one check of a WireGuard file. Needs conf_load first. Sets WG_ADDRS, WG_DNS (IPv4 first; only
# families we have), WG_ALLOWED, WG_ENDPOINT and WG_V6.
wg_check() {
  local file=$1 size out kind line val a v4addr=0 v6addr=0 all4=0 all6=0
  local -a dns4=() dns6=()
  WG_ADDRS=() WG_DNS=() WG_ALLOWED=() WG_ENDPOINT="" WG_V6=0
  { [ -f "$file" ] && [ -r "$file" ]; } || { echo "wg config: cannot read the file" >&2; return 1; }
  size=$(wc -c <"$file")
  ((size <= 8192)) || { echo "wg config: larger than 8 KiB" >&2; return 1; }
  (($(tr -d '\000' <"$file" | wc -c) == size)) || { echo "wg config: has a NUL byte" >&2; return 1; }
  out=$(wg_awk check "$file") || return 1
  while read -r kind line val; do
    case $kind in
      address)
        cidr_ok "$val" || { echo "wg config: line $line: bad Address" >&2; return 1; }
        a=${val%/*}
        ! addr_local_only "$a" || { echo "wg config: line $line: Address is loopback, multicast or link-local" >&2; return 1; }
        addr_free "$a" || { echo "wg config: line $line: Address collides with NET4, NET6 or the placeholder" >&2; return 1; }
        # the one address, whatever length the file says: a wider one would add
        # a route into the tunnel that nothing here asked for
        if [[ $a == *:* ]]; then
          WG_ADDRS+=("$(ip6_text "$(ip6_hex "$a")")/128") v6addr=1
        else
          WG_ADDRS+=("$a/32") v4addr=1
        fi
        ;;
      allowedips)
        cidr_ok "$val" need-len || { echo "wg config: line $line: bad AllowedIPs" >&2; return 1; }
        WG_ALLOWED+=("$val")
        [ "$val" != 0.0.0.0/0 ] || all4=1
        [[ $val != *:*/0 ]] || all6=1
        ;;
      dns)
        dns_usable "$val" || { echo "wg config: line $line: DNS entries must be IP addresses of a resolver" >&2; return 1; }
        addr_free "$val" || { echo "wg config: line $line: DNS collides with NET4, NET6 or the placeholder" >&2; return 1; }
        if addr_cgnat "$val"; then
          echo "wg config: line $line: warning: a DNS address in 100.64/10 is likely to fail: Tailscale drops answers from that range" >&2
        fi
        # in the form `ip` prints, which vpnexit-status compares against
        if [[ $val == *:* ]]; then dns6+=("$(ip6_text "$(ip6_hex "$val")")"); else dns4+=("$val"); fi
        ;;
      endpoint) WG_ENDPOINT=$val ;;
      *) ;;
    esac
  done <<<"$out"
  ((all4)) || { echo "wg config: AllowedIPs must hold 0.0.0.0/0" >&2; return 1; }
  ((v4addr)) || { echo "wg config: no IPv4 Address" >&2; return 1; }
  # IPv6 only with both: without ::/0 wg would swallow what we route to it
  ((v6addr && all6)) && WG_V6=1
  WG_DNS=("${dns4[@]}")
  ((WG_V6)) && WG_DNS+=("${dns6[@]}")
  ((${#WG_DNS[@]})) || { echo "wg config: no DNS address of a family the tunnel carries" >&2; return 1; }
}

# ---- resolver, firewall ----------------------------------------------------

# tailscaled's resolv.conf. A rename is enough: it sees the whole directory.
write_resolv() {
  local d f="$ROOT/etc/resolv.conf"
  for d in "$@"; do printf 'nameserver %s\n' "$d"; done >"$f.new"
  chmod 0644 "$f.new"
  mv "$f.new" "$f"
}

# stdin: `nft -j list ruleset`. Prints the forward chains that can drop what we
# forward. firewalld rejects by a last rule, not by policy, so it is named too.
forward_drops() {
  jq -r '.nftables[] | .chain // empty
    | select(.hook == "forward" and (.policy == "drop" or .table == "firewalld"))
    | select(.table != "vpnexit")
    | "\(.family) \(.table) \(.name)"'
}

# stdin: the same. True if ufw's chains are loaded.
is_ufw() {
  jq -e 'any(.nftables[] | .chain // empty; .name | startswith("ufw-"))' >/dev/null
}
