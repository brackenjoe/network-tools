#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Joe Fernandez
# Remove exitsel. Run ON THE ROUTER as root. --purge also removes /etc/exitsel.conf.
set -eu

[ -f /etc/glversion ] || { echo "exitsel: /etc/glversion missing, this is not a GL.iNet router" >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "exitsel: run as root" >&2; exit 1; }
purge=0
case "${1:-}" in
    '') ;;
    --purge) purge=1 ;;
    *) echo "usage: uninstall.sh [--purge]" >&2; exit 2 ;;
esac

if [ -x /etc/init.d/exitsel ]; then
    /etc/init.d/exitsel stop || true
    /etc/init.d/exitsel disable || true
fi
cd / # this script, and the caller, may be in the directory removed below
rm -f /etc/init.d/exitsel /lib/upgrade/keep.d/exitsel
rm -rf /usr/share/exitsel
if [ "$purge" = 1 ]; then
    rm -f /etc/exitsel.conf
    echo "exitsel: removed, including /etc/exitsel.conf."
else
    echo "exitsel: removed. /etc/exitsel.conf left in place (--purge removes it)."
fi
echo "exitsel: the exit node setting (tailscale.settings.exit_node_ip) is left as it was."
