#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Joe Fernandez
# Offline checks for exitsel. Run: sh test.sh   (exit 0 = all passed)
here=$(cd "$(dirname "$0")" && pwd)
CGI="$here/www/cgi-bin/exitsel"
T=$(mktemp -d)
# shellcheck disable=SC2154
trap 'for p in $(cat "$T/pids" 2>/dev/null); do kill "$p" 2>/dev/null; done; rm -rf "$T"' EXIT
export STUB_CALLS="$T/calls" STUB_UCI_DB="$T/uci.db" STUB_FIXTURES="$here/tests/fixtures" STUB_PIDS="$T/pids" STUB_LEAKS="$T/leaks"
: > "$T/leaks"
export EXITSEL_CONF="$here/tests/fixtures/exitsel.conf" EXITSEL_LOCK="$T/lock"
export EXITSEL_KILLSWITCH="$here/tests/stubs/killswitch" EXITSEL_RESTART="$here/tests/stubs/restart now"
export EXITSEL_SYNC="$here/tests/stubs/sync"
export EXITSEL_LOGGER="$here/tests/stubs/logger"
export PATH="$here/tests/stubs:$PATH"
pass=0; fail=0
ok() { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); echo "FAIL: $1"; }
check() { if [ "$2" = "$3" ]; then ok; else bad "$1: got [$2] want [$3]"; fi; }
# until CMD...: retries for up to 10 s
until_() { i=0; until "$@"; do i=$((i + 1)); [ "$i" -le 100 ] || return 1; sleep 0.1; done; }
free() { flock -n "$EXITSEL_LOCK" true; }
# a switch goes on after the answer: wait for it before reading what it did
settle() { until_ free || bad "switch did not finish (lock still held)"; }

reset() { # enabled run_exit_node exit_node_ip
    settle
    printf 'tailscale.settings.enabled=%s\ntailscale.settings.run_exit_node=%s\ntailscale.settings.exit_node_ip=%s\n' "$1" "$2" "$3" > "$T/uci.db"
    : > "$T/calls"
}
# cgi METHOD BODY [extra env as VAR=val ...]: writes $T/out; stdout goes through a pipe so a
# child still holding it would block this call.
cgi() {
    m="$1"; b="$2"; shift 2
    printf '%s' "$b" | env REQUEST_METHOD="$m" CONTENT_LENGTH="${#b}" SERVER_ADDR=198.51.100.1 SERVER_PORT=8480 \
        HTTP_HOST=198.51.100.1:8480 CONTENT_TYPE=application/x-exitsel REMOTE_ADDR=198.51.100.50 "$@" ${CGI_SH:-busybox sh} "$CGI" | cat > "$T/out"
}
code() { s=$(sed -n 's/^Status: \([0-9]*\).*/\1/p' "$T/out"); echo "${s:-200}"; }
body() { sed '1,/^\r*$/d' "$T/out"; }
jq() { body | python3 -c 'import json,sys; d=json.load(sys.stdin); v=eval(sys.argv[1]); print(json.dumps(v) if not isinstance(v,str) else v)' "$1"; }
writes() { grep -c '^uci set' "$T/calls"; }
calls() { grep -v '^uci -q get\|^uci get' "$T/calls" | tr '\n' ';'; }

echo "== GET"
reset 1 0 192.0.2.20; STUB_TS=running_proton.json cgi GET ""
check "GET 200" "$(code)" 200
check "GET json" "$(body | python3 -c 'import json,sys;json.load(sys.stdin);print(1)')" 1
grep -qi '^Content-Type: application/json' "$T/out" && ok || bad "content-type"
grep -qi '^Cache-Control: no-store' "$T/out" && ok || bad "cache-control"
check "choices" "$(jq 'd["choices"]')" '[{"id": "off", "label": "Off", "ip": ""}, {"id": "home", "label": "exit-home", "ip": "192.0.2.10"}, {"id": "proton", "label": "exit-vpn", "ip": "192.0.2.20"}]'
check "configured proton" "$(jq 'd["configured"]')" proton
check "configured_ip" "$(jq 'd["configured_ip"]')" 192.0.2.20
check "enabled" "$(jq 'd["enabled"]')" true
check "run_exit_node" "$(jq 'd["run_exit_node"]')" false
check "backend" "$(jq 'd["backend"]')" Running
check "active_ip stripped" "$(jq 'd["active_ip"]')" 192.0.2.20
check "active_online" "$(jq 'd["active_online"]')" true
reset 1 0 ""; STUB_TS=running_none.json cgi GET ""
check "configured off" "$(jq 'd["configured"]')" off
check "none active_ip" "$(jq 'd["active_ip"]')" ""
check "none active_online" "$(jq 'd["active_online"]')" false
check "none backend" "$(jq 'd["backend"]')" Running
reset 1 0 192.0.2.10; STUB_TS=exit_offline.json cgi GET ""
check "configured home" "$(jq 'd["configured"]')" home
check "offline node" "$(jq 'd["active_online"]')" false
reset 1 0 203.0.113.9; STUB_TS=running_proton.json cgi GET ""
check "configured other" "$(jq 'd["configured"]')" other
check "other ip" "$(jq 'd["configured_ip"]')" 203.0.113.9
reset 0 1 ""; STUB_TS=fail cgi GET ""
check "tailscale failing code" "$(code)" 200
check "tailscale failing backend" "$(jq 'd["backend"]')" ""
check "tailscale failing active" "$(jq 'd["active_ip"]')" ""
check "enabled false" "$(jq 'd["enabled"]')" false
check "run_exit_node true" "$(jq 'd["run_exit_node"]')" true
check "GET no uci set" "$(writes)" 0

echo "== GET refusals (DNS rebinding)"
gref() { # name ; a GET the guard refuses: nothing read, nothing told
    check "$1 code" "$(code)" 403
    check "$1 error" "$(jq 'd["error"]')" "bad Host"
    body | grep -q choices && bad "$1 body holds choices" || ok
    body | grep -q '[0-9]*\.[0-9]*\.[0-9]*\.[0-9]' && bad "$1 body holds an address" || ok
    [ -s "$T/calls" ] && bad "$1 ran: $(cat "$T/calls")" || ok
}
reset 1 0 192.0.2.20; STUB_TS=running_proton.json cgi GET "" HTTP_HOST=evil.example:8480; gref "GET foreign Host"
reset 1 0 192.0.2.20; STUB_TS=running_proton.json cgi GET "" HTTP_HOST=198.51.100.1; gref "GET Host without port"
reset 1 0 192.0.2.20; STUB_TS=running_proton.json cgi GET "" HTTP_HOST=; gref "GET empty Host"
reset 1 0 192.0.2.20; STUB_TS=running_proton.json cgi GET "" SERVER_ADDR= HTTP_HOST=:8480; gref "GET empty SERVER_ADDR"
reset 1 0 ""; cgi GET "" HTTP_HOST=198.51.100.1:8480; check "GET right Host" "$(code)" 200
reset 1 0 ""; cgi GET "" SERVER_PORT=80 HTTP_HOST=198.51.100.1; check "GET port 80 bare host" "$(code)" 200

echo "== shipped conf"
reset 1 0 ""; EXITSEL_CONF="$here/exitsel.conf" cgi GET ""
check "shipped conf: GET 200" "$(code)" 200
check "shipped conf: only off" "$(jq 'd["choices"]')" '[{"id": "off", "label": "Off", "ip": ""}]'
reset 1 0 ""; EXITSEL_CONF="$here/exitsel.conf" cgi POST "choice=home"
check "shipped conf: POST home code" "$(code)" 400
check "shipped conf: POST home error" "$(jq 'd["error"]')" "unknown choice"
check "shipped conf: POST home no uci set" "$(writes)" 0

echo "== POST switch"
for pair in "proton:192.0.2.20" "home:192.0.2.10" "off:"; do
    id="${pair%%:*}"; ip="${pair#*:}"
    reset 1 0 ""; cgi POST "choice=$id"
    check "POST $id code" "$(code)" 200
    check "POST $id body" "$(jq 'd["ok"]')" true
    check "POST $id configured" "$(jq 'd["configured"]')" "$id"
    settle
    check "POST $id sequence" "$(calls)" "uci set tailscale.settings.exit_node_ip=$ip;uci commit tailscale;killswitch;sync;logger -t exitsel set $id ($ip) from 198.51.100.50;restart now;"
    check "POST $id stored" "$(grep '^tailscale.settings.exit_node_ip=' "$T/uci.db")" "tailscale.settings.exit_node_ip=$ip"
    check "POST $id other options untouched" "$(grep -c . "$T/uci.db")" 3
done

echo "== POST refusals"
refuse() { # name want-code ; asserts no write and no restart
    check "$1 code" "$(code)" "$2"
    check "$1 no uci set" "$(writes)" 0
    grep -q restart "$T/calls" && bad "$1 restarted" || ok
    check "$1 ok false" "$(jq 'd["ok"]')" false
}
reset 1 0 ""; cgi POST "choice=proton" CONTENT_TYPE=application/x-www-form-urlencoded HTTP_X_EXITSEL=1; refuse "old style X-Exitsel + form type" 403
reset 1 0 ""; cgi POST "choice=proton" CONTENT_TYPE=; refuse "no content type" 403
reset 1 0 ""; cgi POST "choice=proton" CONTENT_TYPE=text/plain; refuse "text/plain" 403
reset 1 0 ""; cgi POST "choice=proton" CONTENT_TYPE=application/x-www-form-urlencoded; refuse "form type" 403
reset 1 0 ""; cgi POST "choice=proton" CONTENT_TYPE="application/x-exitsel; boundary=x"; refuse "other parameter" 403
reset 1 0 ""; cgi POST "choice=proton" CONTENT_TYPE="application/x-exitsel; charset=utf-8;x=1"; refuse "charset plus more" 403
reset 1 0 ""; cgi POST "choice=proton" CONTENT_TYPE="application/x-exitselx"; refuse "type prefix only" 403
reset 1 0 ""; cgi POST "choice=proton" HTTP_ORIGIN=http://evil.example; refuse "origin mismatch" 403
reset 1 0 ""; cgi POST "choice=proton" HTTP_ORIGIN=https://198.51.100.1:8480; refuse "origin wrong scheme" 403
reset 1 0 ""; cgi POST "choice=proton" CONTENT_TYPE="application/x-exitsel; charset=UTF-8"; check "charset passes" "$(code)" 200
reset 1 0 ""; cgi POST "choice=proton" HTTP_ORIGIN=http://198.51.100.1:8480; check "matching origin passes" "$(code)" 200
reset 1 0 ""; cgi POST "choice=proton" HTTP_ORIGIN=; check "empty origin passes" "$(code)" 200
reset 1 0 ""; cgi POST "choice=proton"; check "absent origin passes" "$(code)" 200
reset 1 0 ""; cgi POST "choice=proton" HTTP_HOST=evil.example:8480; refuse "wrong host" 403
reset 1 0 ""; cgi POST "choice=proton" HTTP_HOST=198.51.100.1; refuse "host no port" 403
reset 1 0 ""; cgi POST "choice=proton" HTTP_HOST=; refuse "empty host" 403
reset 1 0 ""; cgi POST "choice=proton" SERVER_PORT=80 HTTP_HOST=198.51.100.1; check "port 80 bare host" "$(code)" 200
reset 1 0 ""; cgi POST "choice=nope"; refuse "unknown id" 400
reset 1 0 ""; cgi POST "choice=;reboot"; refuse "semicolon" 400
reset 1 0 ""; cgi POST 'choice=$(x)'; refuse "subshell" 400
reset 1 0 ""; cgi POST "choice=192.0.2.20"; refuse "address" 400
reset 1 0 ""; cgi POST "choice=PROTON"; refuse "uppercase" 400
reset 1 0 ""; cgi POST "choice="; refuse "empty id" 400
reset 1 0 ""; cgi POST "id=proton"; refuse "wrong key" 400
reset 1 0 ""; cgi POST "choice=abcdefghijklmnopq"; refuse "17 chars" 400
reset 1 0 ""; cgi POST "choice=proton$(printf 'a%.0s' $(seq 1 80))"; refuse "oversized" 400
reset 1 0 ""; cgi POST "choice=proton" CONTENT_LENGTH=abc; refuse "bad length" 400
reset 0 0 ""; cgi POST "choice=proton"; refuse "enabled=0" 409
reset 1 1 ""; cgi POST "choice=proton"; refuse "run_exit_node=1" 409
reset 1 0 ""; cgi PUT "choice=proton"; refuse "PUT" 405
reset 1 0 ""; cgi OPTIONS ""; refuse "OPTIONS" 405
reset 1 0 ""; cgi DELETE ""; refuse "DELETE" 405
grep -qi 'access-control' "$T/out" && bad "CORS header sent" || ok
reset 1 0 ""; cgi OPTIONS "" HTTP_HOST=evil.example:8480; refuse "OPTIONS foreign Host" 403
grep -qi 'access-control' "$T/out" && bad "CORS header sent" || ok

echo "== conf lines"
C="$T/c.conf"
conf() { printf "$@" > "$C"; } # FORMAT [ARGS]
cget() { cgi GET "" EXITSEL_CONF="$C"; }
cpost() { cgi POST "choice=$1" EXITSEL_CONF="$C"; }
strict() { body | python3 -c 'import json,sys; json.loads(sys.stdin.buffer.read().decode("utf-8")); print(1)' 2>/dev/null; }
errs() { jq 'd["conf_errors"]'; }
ids() { jq '",".join(c["id"] for c in d["choices"])'; }
stored() { sed -n 's/^tailscale\.settings\.exit_node_ip=//p' "$T/uci.db"; }
rejected() { # name line-number id ; the line is neither offered nor accepted
    reset 1 0 192.0.2.20; cget
    check "$1: JSON" "$(strict)" 1
    check "$1: conf_errors" "$(errs)" "[$2]"
    reset 1 0 192.0.2.20; cpost "$3"; refuse "$1: POST" 400
}
reset 1 0 ""; cgi GET ""; check "good conf: no errors" "$(errs)" "[]"
conf "off|Off|\nhome|Home|<the node's Tailscale IPv4 address>\n"
rejected "placeholder address" 2 home
conf 'off|Off| \nhome|Home|192.0.2.10\n'
reset 1 0 192.0.2.10; cpost off
check "trailing blank: POST off" "$(code)" 200
check "trailing blank: empty value written" "$(stored)" ""
reset 1 0 ""; cget; check "trailing blank: ip empty" "$(jq 'd["choices"][0]["ip"]')" ""
check "trailing blank: no errors" "$(errs)" "[]"
conf '  off | Off |  \n\thome\t|\tMy node\t|\t192.0.2.10\t\n'
reset 1 0 192.0.2.10; cget
check "fields trimmed" "$(jq '[d["configured"], d["choices"][1]["label"], d["choices"][1]["ip"]]')" '["home", "My node", "192.0.2.10"]'
conf 'off|Off|\nhome|Home\n'
rejected "one pipe" 2 home
conf 'off|Off|\nhome|Home|192.0.2.10|x\n'
rejected "three pipes" 2 home
conf '# c\r\n\r\noff|Off|\r\nhome|Home|192.0.2.10\r\n'
reset 1 0 192.0.2.10; cget
check "CRLF: no errors" "$(errs)" "[]"
check "CRLF: configured" "$(jq 'd["configured"]')" home
check "CRLF: ip" "$(jq 'd["choices"][1]["ip"]')" 192.0.2.10
reset 1 0 ""; cpost home; check "CRLF: written without CR" "$(stored)" 192.0.2.10
reset 1 0 192.0.2.10; cpost off; check "CRLF: off written empty" "$(stored)" ""
conf 'off|Off|\nhome|My\tnode|192.0.2.10\n'
rejected "tab in label" 2 home
conf 'off|Off|\nhome|a\033b|192.0.2.10\n'
rejected "escape in label" 2 home
conf '# c\n\noff|Off|\nHome|Home|192.0.2.10\n'
rejected "uppercase id, file line number" 4 home
conf 'off|Off|\nabcdefghijklmnopq|Home|192.0.2.10\n'
reset 1 0 ""; cget; check "17 char id" "$(errs)" "[2]"
conf 'off|Off|\nhome||192.0.2.10\n'
rejected "empty label" 2 home
conf 'off|Off|\nhome|%s|192.0.2.10\n' "$(printf 'a%.0s' $(seq 1 41))"
rejected "41 character label" 2 home
conf 'off|Off|\nhome|%s|192.0.2.10\n' "$(printf '\303\251%.0s' $(seq 1 40))"
reset 1 0 ""; cget
check "40 two-byte characters" "$(errs)" "[]"
check "40 two-byte characters: JSON" "$(strict)" 1
conf 'off|Off|\nhome|\303\251 \342\202\254 \360\237\214\215|192.0.2.10\n'
reset 1 0 ""; cget; check "UTF-8 label" "$(errs)" "[]"
for bytes in '\351' 'a\200' '\300\257' '\355\240\200' '\364\220\200\200' '\342\202'; do
    conf "off|Off|\nhome|x${bytes}|192.0.2.10\n"
    rejected "not UTF-8 $bytes" 2 home
done
for ip in 256.1.1.1 192.0.2 192.0.2.10.1 192.0.2. .0.2.10 192..2.10 192.0.2."010" 1a.0.2.10 192.0.2.10/32 '192.0. 2.10'; do
    conf 'off|Off|\nhome|Home|%s\n' "$ip"
    rejected "ip $ip" 2 home
done
conf 'off|Off|\nhome|Home|192.0.2.10\nhome|Other|192.0.2.20\n'
reset 1 0 ""; cget
check "duplicate id: errors" "$(errs)" "[3]"
check "duplicate id: offered once" "$(ids)" off,home
reset 1 0 ""; cpost home; check "duplicate id: first wins" "$(stored)" 192.0.2.10
conf 'home|Home\noff|Off|\nbad\nhome|Home|192.0.2.10'
reset 1 0 ""; cget
check "invalid line does not take the id; no final newline" "$(ids)" off,home
check "two bad lines" "$(errs)" "[1, 3]"
conf '%s\n' 'off|Off|' 'q|a"b\c|' 'x|$(reboot) * %s|192.0.2.10' '-n|-n|' '|' '||' '*|*|*' '"|"|"' '\|\|\' "'|'|'"
printf 'h|\377\376|\n\000\001|\002|\003\n' >> "$C"
reset 1 0 ""; cget
check "hostile conf: 200" "$(code)" 200
check "hostile conf: JSON" "$(strict)" 1
check "hostile conf: label kept as text" "$(jq 'd["choices"][2]["label"]')" '$(reboot) * %s'
for f in "$T/missing" "$T"; do
    reset 1 0 ""; cgi GET "" EXITSEL_CONF="$f"
    check "no conf $f: choices" "$(jq 'd["choices"]')" "[]"
    check "no conf $f: errors" "$(errs)" "[0]"
    check "no conf $f: configured" "$(jq 'd["configured"]')" other
    reset 1 0 ""; cgi POST "choice=off" EXITSEL_CONF="$f"; refuse "no conf $f: POST" 400
done

conf 'off|Off|\nother|Other|192.0.2.10\n'
rejected "reserved id other" 2 other

echo "== off is the empty ip"
conf 'direct|Direct|\noff|Not off|192.0.2.10\nnone|None|\n'
reset 1 0 ""; cget; check "first empty-ip line" "$(jq 'd["configured"]')" direct
reset 1 0 192.0.2.10; cget; check "id off with an address" "$(jq 'd["configured"]')" off
reset 1 0 ""; cpost direct; check "POST direct" "$(code)" 200
conf 'off|Not off|192.0.2.10\n'
reset 1 0 ""; cget; check "no empty-ip line" "$(jq 'd["configured"]')" other

echo "== GL.iNet scripts missing"
: > "$T/noexec"
for set_ in "EXITSEL_KILLSWITCH=$T/missing" "EXITSEL_KILLSWITCH=$T/noexec" "EXITSEL_RESTART=$T/missing restart" "EXITSEL_RESTART=$T/noexec restart"; do
    reset 1 0 ""; rm -f "$T/nolock"
    cgi POST "choice=proton" "$set_" EXITSEL_LOCK="$T/nolock"
    refuse "$set_" 500
    check "$set_ error" "$(jq 'd["error"]')" "GL.iNet's Tailscale scripts are missing"
    [ -e "$T/nolock" ] && bad "$set_ took the lock" || ok
    reset 1 0 ""; cgi GET "" "$set_"; check "$set_: GET still 200" "$(code)" 200
done

echo "== install and uninstall (relocated copies)"
# The scripts run as they are, with /etc/, /usr/ and /lib/ moved under a temp root.
R="$T/root"; SRC="$R/src"
mkdir -p "$SRC/www/cgi-bin" "$R/bin" "$R/etc/init.d" "$R/usr/bin"
cp "$here/www/index.html" "$SRC/www/"; cp "$here/www/cgi-bin/exitsel" "$SRC/www/cgi-bin/"
cp "$here/exitsel.conf" "$here/keep.d" "$SRC/"
safe=1
for f in install.sh uninstall.sh exitsel.init; do
    [ -f "$here/$f" ] || safe=0
    sed -e "s#/etc/#$R/etc/#g" -e "s#/usr/#$R/usr/#g" -e "s#/lib/#$R/lib/#g" "$here/$f" > "$SRC/$f"
    chmod 0755 "$SRC/$f"
    if sed -E "s#$R/(etc|usr|lib)/##g" "$SRC/$f" | grep -qE '(^|[^A-Za-z0-9_])/(etc|usr|lib)(/|$|[^A-Za-z0-9_])'; then safe=0; fi
done
printf '#!/bin/sh\necho 0\n' > "$R/bin/id"
printf '#!/bin/sh\necho "init $2" >> "$STUB_CALLS"\n' > "$R/etc/rc.common"
# curl stub: run the installed CGI for http://HOST:PORT/...
cat > "$R/bin/curl" <<EOS
#!/bin/sh
for url; do :; done
h=\${url#http://}; h=\${h%%/*}
env REQUEST_METHOD=GET SERVER_ADDR="\${h%:*}" SERVER_PORT="\${h##*:}" HTTP_HOST="\$h" EXITSEL_CONF="$R/etc/exitsel.conf" \\
    busybox sh "$R/usr/share/exitsel/www/cgi-bin/exitsel" | sed '1,/^\r*\$/d'
EOS
chmod +x "$R/bin/id" "$R/bin/curl" "$R/etc/rc.common"
: > "$R/etc/glversion"
run() { PATH="$R/bin:$PATH" sh "$@" > "$R/out" 2>&1; rc=$?; }
said() { grep -qF -- "$2" "$R/out" && ok || bad "$1: output lacks [$2]: $(cat "$R/out")"; }
unsaid() { grep -qF -- "$2" "$R/out" && bad "$1: output has [$2]" || ok; }
gone() { [ -e "$R$2" ] && bad "$1: $2 is there" || ok; }
there() { [ -e "$R$2" ] && ok || bad "$1: $2 is missing"; }
nothing() { for p in /usr/share/exitsel /etc/exitsel.conf /etc/init.d/exitsel /lib; do gone "$1" "$p"; done; }
vendor() { printf '#!/bin/sh\n' > "$R/usr/bin/$1"; chmod 0755 "$R/usr/bin/$1"; }
# bin_without NAME DIR: a PATH directory with what the scripts need, but no NAME
# (NAME "-" leaves nothing out). dash then finds nothing else; busybox sh would
# still run its own applets.
bin_without() {
    mkdir -p "$2"
    for c in sh dirname mkdir cp chmod sleep cat sed env busybox grep tail mv tr head wc readlink timeout flock; do
        [ "$c" = "$1" ] || ln -sf "$(command -v "$c")" "$2/$c"
    done
    for c in uci jsonfilter; do [ "$c" = "$1" ] || ln -sf "$here/tests/stubs/$c" "$2/$c"; done
}
DASH=$(command -v dash)

if [ "$safe" = 1 ]; then
    printf 'network.lan.ipaddr=198.51.100.1\n' > "$T/uci.db"; : > "$T/calls"
    vendor gl_tailscale
    run "$SRC/install.sh"; [ "$rc" != 0 ] && ok || bad "installed without ts_killswitch"
    said "no killswitch" "$R/usr/bin/ts_killswitch"; nothing "no killswitch"
    rm -f "$R/usr/bin/gl_tailscale"; vendor ts_killswitch
    run "$SRC/install.sh"; [ "$rc" != 0 ] && ok || bad "installed without gl_tailscale"
    said "no gl_tailscale" "$R/usr/bin/gl_tailscale"; nothing "no gl_tailscale"
    : > "$R/usr/bin/gl_tailscale"
    run "$SRC/install.sh"; [ "$rc" != 0 ] && ok || bad "installed with a non-executable gl_tailscale"
    nothing "non-executable"
    check "refusals ran no init" "$(grep -c '^init' "$T/calls")" 0
    vendor gl_tailscale
    for x in timeout flock jsonfilter; do
        bin_without "$x" "$R/no-$x"
        PATH="$R/bin:$R/no-$x" "$DASH" "$SRC/install.sh" > "$R/out" 2>&1; rc=$?
        [ "$rc" != 0 ] && ok || bad "installed without $x"
        said "no $x" "$x is not found, nothing installed"; nothing "no $x"
    done
    run "$SRC/install.sh"; check "fresh install rc" "$rc" 0
    for p in www/index.html www/cgi-bin/exitsel uninstall.sh; do there "fresh" "/usr/share/exitsel/$p"; done
    gone "fresh: not served" /usr/share/exitsel/www/uninstall.sh
    there fresh /etc/exitsel.conf; there fresh /etc/init.d/exitsel; there fresh /lib/upgrade/keep.d/exitsel
    check "uninstall.sh mode" "$(stat -c %a "$R/usr/share/exitsel/uninstall.sh" 2>/dev/null)" 755
    said fresh "has no exit nodes yet"
    said fresh "sh $R/usr/share/exitsel/uninstall.sh"
    unsaid fresh "warning"
    printf 'off|Off|\nhome|Home\nbad\n' > "$R/etc/exitsel.conf"; cp "$R/etc/exitsel.conf" "$R/kept"
    run "$SRC/install.sh"; check "reinstall rc" "$rc" 0
    cmp -s "$R/kept" "$R/etc/exitsel.conf" && ok || bad "reinstall changed the conf"
    said reinstall "warning"; said reinstall "line(s) 2,3"
    unsaid reinstall "has no exit nodes yet"
    cp "$R/etc/exitsel.conf" "$R/kept"
    ( cd "$R/usr/share/exitsel" 2>/dev/null && PATH="$R/bin:$PATH" sh "$R/usr/share/exitsel/uninstall.sh" > "$R/out" 2>&1 ); check "uninstall from installed path rc" "$?" 0
    gone uninstall /usr/share/exitsel; gone uninstall /etc/init.d/exitsel; gone uninstall /lib/upgrade/keep.d/exitsel
    cmp -s "$R/kept" "$R/etc/exitsel.conf" && ok || bad "uninstall touched the conf"
    said uninstall "exitsel: removed."
    run "$SRC/install.sh"
    run "$R/usr/share/exitsel/uninstall.sh" --purge; check "--purge rc" "$rc" 0
    gone purge /usr/share/exitsel; gone purge /etc/exitsel.conf; gone purge /etc/init.d/exitsel
else
    bad "relocated scripts still name a system path: not run"
fi

echo "== lock"
reset 1 0 ""
flock "$T/lock" sh -c 'echo $$ > "$1"; exec sleep 6' sh "$T/holder" &
sleep 0.5
cgi POST "choice=proton"; refuse "lock held" 409
kill "$(cat "$T/holder")" 2>/dev/null; sleep 0.3

echo "== detached restart"
# stub NAME: a stub made here, from the script on stdin
stub() { { echo '#!/bin/sh'; cat; } > "$T/$1"; chmod 0755 "$T/$1"; }
started() { [ -s "$T/pids" ]; }
stop_stubs() { for p in $(cat "$T/pids"); do kill "$p" 2>/dev/null; done; : > "$T/pids"; }
alive() { kill -0 "$(head -n 1 "$T/pids")" 2>/dev/null && ! grep -q '^State:.Z' "/proc/$(head -n 1 "$T/pids")/status"; }
reset 1 0 ""; : > "$T/pids"
start=$(date +%s)
EXITSEL_RESTART="$here/tests/stubs/slowrestart" cgi POST "choice=home"
dur=$(( $(date +%s) - start ))
check "slow restart code" "$(code)" 200
[ "$dur" -lt 3 ] && ok || bad "POST took ${dur}s with a 30 s restart"
until_ started && alive && ok || bad "slow restart not running (not started, or killed with the CGI)"
# the lock lasts as long as the restart, well past a second
sleep 1.5
EXITSEL_RESTART="$here/tests/stubs/slowrestart" cgi POST "choice=proton"
check "POST while restart runs" "$(code)" 409
check "POST while restart runs: error" "$(jq 'd["error"]')" "a switch is already running"
check "POST while restart runs: nothing written" "$(writes)" 1
stop_stubs
until_ free && ok || bad "lock held after the restart ended"

echo "== restart longer than the lock limit"
reset 1 0 ""
start=$(date +%s)
EXITSEL_LOCK_MAX=2 EXITSEL_RESTART="$here/tests/stubs/slowrestart" cgi POST "choice=home"
check "limit: code" "$(code)" 200
cgi POST "choice=proton"
check "limit: POST before it" "$(code)" 409
until_ free && ok || bad "limit: lock still held"
dur=$(( $(date +%s) - start ))
[ "$dur" -ge 1 ] && [ "$dur" -le 5 ] && ok || bad "limit: lock freed after ${dur}s with a 2 s limit"
started && alive && ok || bad "limit: the restart was killed, or never ran"
cgi POST "choice=proton"; check "limit: POST after it" "$(code)" 200
stop_stubs

echo "== restart leaving a child behind"
stub daemon <<'EOS'
sleep 20 &
echo $! >> "$STUB_PIDS"
echo restart >> "$STUB_CALLS"
EOS
reset 1 0 ""
EXITSEL_RESTART="$T/daemon" cgi POST "choice=home"
check "grandchild: code" "$(code)" 200
until_ started && until_ free && ok || bad "grandchild keeps the lock"
started && alive && ok || bad "grandchild: not running, so nothing was shown"
stop_stubs

echo "== CGI killed mid-switch"
stub slowks <<'EOS'
echo killswitch >> "$STUB_CALLS"
: > "$STUB_MARK"
sleep "$STUB_SLEEP"
echo "killswitch done" >> "$STUB_CALLS"
EOS
export STUB_MARK="$T/mark" STUB_SLEEP=1
marked() { [ -e "$STUB_MARK" ]; }
# like cgi, in the background, with the CGI's own pid in $T/cgipid
cgi_bg() { # choice [extra env]
    b="choice=$1"; shift
    printf '%s' "$b" | sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$T/cgipid" env REQUEST_METHOD=POST \
        CONTENT_LENGTH="${#b}" SERVER_ADDR=198.51.100.1 SERVER_PORT=8480 HTTP_HOST=198.51.100.1:8480 \
        CONTENT_TYPE=application/x-exitsel REMOTE_ADDR=198.51.100.50 "$@" busybox sh "$CGI" | cat > "$T/out" &
}
killed() { # name want-calls ; SIGKILL to the CGI alone, as uhttpd does
    until_ marked || bad "$1: never got that far"
    # during the kill switch the CGI has usually answered and gone already
    kill -9 "$(cat "$T/cgipid")" 2>/dev/null; hit=$?
    wait
    # the lock is free before the old script's restart would have run, so wait for the call too
    until_ grep -q '^restart' "$T/calls"
    until_ free && ok || bad "$1: lock not free afterwards"
    check "$1: sequence" "$(calls)" "$2"
}
full="uci set tailscale.settings.exit_node_ip=192.0.2.10;uci commit tailscale;killswitch;killswitch done;sync;logger -t exitsel set home (192.0.2.10) from 198.51.100.50;restart now;"
reset 1 0 ""; rm -f "$STUB_MARK"
cgi_bg home EXITSEL_KILLSWITCH="$T/slowks"
killed "killed in kill switch" "$full"
reset 1 0 ""; rm -f "$STUB_MARK"
cgi_bg home EXITSEL_KILLSWITCH="$T/slowks" STUB_UCI_SLOW="$STUB_MARK" STUB_SLEEP=0
killed "killed in commit" "$full"
check "killed in commit: the CGI was there to kill" "$hit" 0
check "killed in commit: no answer" "$(cat "$T/out")" ""

echo "== answer before the kill switch ends"
reset 1 0 ""; rm -f "$STUB_MARK"
start=$(date +%s)
STUB_SLEEP=5 EXITSEL_KILLSWITCH="$T/slowks" cgi POST "choice=home"
dur=$(( $(date +%s) - start ))
check "slow kill switch: code" "$(code)" 200
[ "$dur" -lt 3 ] && ok || bad "POST took ${dur}s with a 5 s kill switch"
grep -q 'killswitch done' "$T/calls" && bad "answered after the kill switch ended" || ok
cgi POST "choice=proton"; check "POST while kill switch runs" "$(code)" 409
settle
check "slow kill switch: sequence" "$(calls)" "$full"

echo "== failures inside the switch"
set_home="uci set tailscale.settings.exit_node_ip=192.0.2.10;"
failed() { # name error calls
    check "$1: code" "$(code)" 500
    check "$1: error" "$(jq 'd["error"]')" "$2"
    until_ free && ok || bad "$1: lock not free"
    check "$1: sequence" "$(calls)" "$3"
}
reset 1 0 ""; STUB_UCI_FAIL='set' cgi POST "choice=home"
failed "failing set" "uci set failed" "$set_home"
reset 1 0 ""; STUB_UCI_FAIL=commit cgi POST "choice=home"
failed "failing commit" "uci commit failed" "${set_home}uci commit tailscale;uci -q revert tailscale.settings.exit_node_ip;"
reset 1 0 ""; STUB_UCI_DIE=1 cgi POST "choice=home"
failed "switch dies before commit" "switch not started" "${set_home}uci commit tailscale;"
stub badks <<'EOS'
echo killswitch >> "$STUB_CALLS"
exit 3
EOS
reset 1 0 ""; EXITSEL_KILLSWITCH="$T/badks" cgi POST "choice=home"
check "failing kill switch: code" "$(code)" 200
settle
check "failing kill switch: sequence" "$(calls)" "${set_home}uci commit tailscale;killswitch;logger -t exitsel kill switch script failed (exit 3);sync;logger -t exitsel set home (192.0.2.10) from 198.51.100.50;restart now;"

stub badrs <<'EOS'
echo restart >> "$STUB_CALLS"
exit 7
EOS
reset 1 0 ""; EXITSEL_RESTART="$T/badrs" cgi POST "choice=home"
check "failing restart: code" "$(code)" 200
settle
check "failing restart: sequence" "$(calls)" "${set_home}uci commit tailscale;killswitch;sync;logger -t exitsel set home (192.0.2.10) from 198.51.100.50;restart;logger -t exitsel restart script failed (exit 7);"
reset 1 0 ""; cgi POST "choice=home" EXITSEL_LOCK="$T/nodir/lock"
check "lock unopenable: code" "$(code)" 500
check "lock unopenable: error" "$(jq 'd["error"]')" "cannot open lock"
check "lock unopenable: nothing written" "$(writes)" 0

echo "== timeout or flock missing"
# under dash: busybox sh counts its own timeout applet as present, whatever PATH says
for x in - timeout flock; do
    bin_without "$x" "$T/no-$x"
    reset 1 0 ""
    CGI_SH="$DASH" cgi POST "choice=home" PATH="$here/tests/stubs:$T/no-$x"
    # the uci and jsonfilter links point into tests/stubs, which is first anyway
    if [ "$x" = - ]; then
        check "control, nothing missing: code" "$(code)" 200
        settle
        check "control, nothing missing: restart ran" "$(grep -c '^restart' "$T/calls")" 1
    else
        check "no $x: code" "$(code)" 500
        check "no $x: error" "$(jq 'd["error"]')" "timeout or flock is missing"
        check "no $x: nothing written" "$(writes)" 0
    fi
done

echo "== one limit for the whole switch"
ms() { echo $(( $(date +%s%N) / 1000000 )); }
called() { grep -q '^restart' "$T/calls"; }
reset 1 0 ""
start=$(ms); cgi POST "choice=home"; until_ free; dur=$(( $(ms) - start ))
[ "$dur" -le 2500 ] && ok || bad "a quick switch held the lock ${dur} ms: finished worker not seen"
# busybox sh runs its own timeout applet; coreutils' is reached through dash
for sh_ in "busybox sh" "$DASH"; do
    n="limit, $sh_"
    reset 1 0 ""; rm -f "$STUB_MARK"; : > "$T/pids"
    CGI_SH="$sh_" STUB_SLEEP=3 EXITSEL_LOCK_MAX=2 EXITSEL_KILLSWITCH="$T/slowks" \
        EXITSEL_RESTART="$here/tests/stubs/slowrestart" cgi POST "choice=home"
    start=$(ms)
    check "$n: code" "$(code)" 200
    until_ free; dur=$(( $(ms) - start ))
    [ "$dur" -ge 1200 ] && [ "$dur" -le 4000 ] && ok || bad "$n: lock freed ${dur} ms after the answer, limit 2 s"
    until_ called && until_ started && ok || bad "$n: the restart never ran"
    sleep 1.5
    started && alive && ok || bad "$n: the restart was killed"
    stop_stubs
done
# the limit passes while the restart runs, under coreutils timeout too
reset 1 0 ""
CGI_SH="$DASH" EXITSEL_LOCK_MAX=2 EXITSEL_RESTART="$here/tests/stubs/slowrestart" cgi POST "choice=home"
until_ free && until_ started && ok || bad "coreutils: lock still held"
sleep 1.5
started && alive && ok || bad "coreutils: the limit killed the restart"
stop_stubs

echo "== signals in the switch"
stub sigs <<'EOS'
sed -n 's/^SigIgn:[[:space:]]*//p' /proc/$$/status >> "$STUB_SIGS"
EOS
export STUB_SIGS="$T/sigmasks"; : > "$STUB_SIGS"
reset 1 0 ""; EXITSEL_KILLSWITCH="$T/sigs" EXITSEL_RESTART="$T/sigs" cgi POST "choice=home"
settle
check "kill switch and restart both ran" "$(grep -c . "$STUB_SIGS")" 2
while read -r mask; do
    check "SIGPIPE not ignored ($mask)" "$(( 0x$mask & 0x1000 ))" 0
done < "$STUB_SIGS"
check "commands handed the lock fd" "$(sort -u "$T/leaks" | tr '\n' ' ')" ""

echo "== large and broken status"
# size N: a valid status of exactly N bytes
size() { python3 -c 'import sys; a="{\"BackendState\":\"Running\",\"Pad\":\""; z="\"}"; sys.stdout.write(a + "x" * (int(sys.argv[1]) - len(a) - len(z)) + z)' "$1" > "$T/st$1.json"; }
serr() { jq 'd["status_error"]'; }
for n in 131072 300000; do
    size "$n"; check "status $n: size" "$(wc -c < "$T/st$n.json")" "$n"
    reset 1 0 ""; STUB_TS="st$n.json" cgi GET "" STUB_FIXTURES="$T"
    check "status $n: backend" "$(jq 'd["backend"]')" Running
    check "status $n: status_error" "$(serr)" false
done
reset 1 0 ""; STUB_TS=running_proton.json cgi GET ""
check "good status: status_error" "$(serr)" false
check "GET fields in order" "$(jq '",".join(d)')" choices,configured,configured_ip,enabled,run_exit_node,backend,active_ip,active_online,conf_errors,status_error
printf 'not json at all\n' > "$T/notjson"
printf '{"BackendState":"Run\\"ning"}' > "$T/badchars"
: > "$T/empty"
for f in notjson badchars; do
    reset 1 0 ""; STUB_TS="$f" cgi GET "" STUB_FIXTURES="$T"
    check "status $f: code" "$(code)" 200
    check "status $f: backend" "$(jq 'd["backend"]')" ""
    check "status $f: status_error" "$(serr)" true
done
reset 1 0 ""; STUB_TS=empty cgi GET "" STUB_FIXTURES="$T"
check "status empty: status_error" "$(serr)" false
reset 1 0 ""; STUB_TS=fail cgi GET ""
check "tailscale failing: status_error" "$(serr)" false

echo "== nothing left running"
settle
# every process started here carries this run's STUB_CALLS in its environment
left() {
    env -u STUB_CALLS python3 -c 'import glob, sys
want = ("STUB_CALLS=" + sys.argv[1]).encode()
n = 0
for f in glob.glob("/proc/[0-9]*/environ"):
    try: n += want in open(f, "rb").read().split(b"\0")
    except OSError: pass
print(n)' "$T/calls"
}
none_left() { [ "$(left)" = 0 ]; }
until_ none_left && ok || bad "$(left) process(es) left running"

echo "== syntax"
for f in www/cgi-bin/exitsel exitsel.init install.sh uninstall.sh test.sh; do
    sh -n "$here/$f" && busybox sh -n "$here/$f" && ok || bad "sh -n $f"
done
if command -v shellcheck >/dev/null 2>&1; then
    shellcheck -s sh -S warning "$here/www/cgi-bin/exitsel" "$here/install.sh" "$here/uninstall.sh" "$here/exitsel.init" "$here/test.sh" && ok || bad shellcheck
else echo "shellcheck not installed: not run"; fi
[ -x "$CGI" ] && ok || bad "cgi not executable"

echo "== page (browser)"
if [ "${EXITSEL_NO_BROWSER:-0}" = 1 ]; then echo "skipped (EXITSEL_NO_BROWSER=1)"
elif ! node -e 'require("module").createRequire(process.argv[1]).resolve("playwright")' "$here/tests/page-check.js" >/dev/null 2>&1; then
    echo "page check: SKIPPED, playwright not found (set NODE_PATH)"
else
    node "$here/tests/page-check.js" "$here" && ok || bad "page check"
fi

echo "passed $pass, failed $fail"
[ "$fail" -eq 0 ]
