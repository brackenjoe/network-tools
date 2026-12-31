#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Joe Fernandez
# Install exitsel. Run ON THE ROUTER as root, from this unpacked directory.
set -eu

[ -f /etc/glversion ] || { echo "exitsel: /etc/glversion missing, this is not a GL.iNet router" >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "exitsel: run as root" >&2; exit 1; }
# GL.iNet's own scripts do the switching: without them, install nothing
for f in /usr/bin/ts_killswitch /usr/bin/gl_tailscale; do
    [ -x "$f" ] || { echo "exitsel: $f is missing or not executable, nothing installed" >&2; exit 1; }
done
# the CGI needs these; a shell's own applets count
for c in timeout flock jsonfilter; do
    command -v "$c" >/dev/null 2>&1 || { echo "exitsel: $c is not found, nothing installed" >&2; exit 1; }
done
here=$(cd "$(dirname "$0")" && pwd)
for f in www/index.html www/cgi-bin/exitsel exitsel.conf exitsel.init keep.d uninstall.sh; do
    [ -f "$here/$f" ] || { echo "exitsel: $f missing from $here" >&2; exit 1; }
done

dest=/usr/share/exitsel/www
mkdir -p "$dest/cgi-bin" /lib/upgrade/keep.d
cp "$here/www/index.html" "$dest/index.html"
cp "$here/www/cgi-bin/exitsel" "$dest/cgi-bin/exitsel"
chmod 0644 "$dest/index.html"
chmod 0755 "$dest/cgi-bin/exitsel"
# outside www, so it is not served; /tmp, where it came from, may not survive a reboot
cp "$here/uninstall.sh" /usr/share/exitsel/uninstall.sh
chmod 0755 /usr/share/exitsel/uninstall.sh

if [ -e /etc/exitsel.conf ]; then
    echo "exitsel: /etc/exitsel.conf exists, left as it is (new copy: $here/exitsel.conf)"
else
    cp "$here/exitsel.conf" /etc/exitsel.conf
    chmod 0644 /etc/exitsel.conf
    echo "exitsel: /etc/exitsel.conf has no exit nodes yet: edit /etc/exitsel.conf to add yours."
    echo "exitsel: no restart is needed, the CGI reads it on each request."
fi

cp "$here/exitsel.init" /etc/init.d/exitsel
chmod 0755 /etc/init.d/exitsel
cp "$here/keep.d" /lib/upgrade/keep.d/exitsel
chmod 0644 /lib/upgrade/keep.d/exitsel

/etc/init.d/exitsel enable
/etc/init.d/exitsel restart

lanip=$(uci -q get network.lan.ipaddr || true)
lanip="${lanip%%/*}"
[ -n "$lanip" ] || { echo "exitsel: network.lan.ipaddr is empty, the service did not start" >&2; exit 1; }
api="http://$lanip:8480/cgi-bin/exitsel"

fetch() {
    if command -v curl >/dev/null 2>&1; then curl -fsS --max-time 3 "$1"
    else wget -qO- -T 3 "$1"; fi
}

i=0
body=""
while [ "$i" -lt 10 ]; do
    body=$(fetch "$api" 2>/dev/null || true)
    case "$body" in *'"configured"'*) break ;; esac
    body=""
    i=$((i + 1))
    sleep 1
done

if [ -z "$body" ]; then
    echo "exitsel: self-check failed: no usable answer from $api within 10 s" >&2
    echo "exitsel: try: logread | grep -i -e exitsel -e uhttpd" >&2
    exit 1
fi
echo "$body"
case "$body" in
    *'"conf_errors":[]'*) ;;
    *'"conf_errors":[0]'*) echo "exitsel: warning: /etc/exitsel.conf cannot be read" >&2 ;;
    *'"conf_errors":['*)
        bad=${body##*'"conf_errors":['}
        echo "exitsel: warning: /etc/exitsel.conf: line(s) ${bad%%]*} not valid, not offered" >&2 ;;
esac
echo "exitsel: installed. Open http://$lanip:8480/ from a device on the LAN."
echo "exitsel: to remove it: sh /usr/share/exitsel/uninstall.sh"
