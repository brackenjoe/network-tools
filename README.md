# network-tools

Small tools for running your own network gear: routers, exit nodes and the
paths between them. Each tool sits in its own directory with its own README,
installer and tests, and works without the others.

| tool | what it does | runs on |
|---|---|---|
| [exitsel](exitsel/README.md) | A page on a GL.iNet travel router with one button per Tailscale exit node, so anyone on its LAN can change where traffic leaves without opening the admin panel. | GL.iNet firmware with its built-in Tailscale; tried on one model |
| [vpnexit](vpnexit/README.md) | A second Tailscale exit node on a Linux machine you own, whose clients can leave only through your WireGuard VPN. If the VPN drops, their traffic and DNS stop instead of falling back to your own line. | Linux with systemd: written for Debian 12 or later, Ubuntu 24.04 and Raspberry Pi OS; tested on Ubuntu 24.04 in a VM |

They go together: run vpnexit on a machine you own, beside a plain exit node,
and use exitsel on the road to pick between the two.

Both come from one working setup, a Raspberry Pi at an office with two exit nodes
and a travel router that switches between them: [SETUP.md](SETUP.md) describes
it, with what it took and what was measured. vpnexit is a variant of that
setup's VPN node, rebuilt to install on other machines.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE). Not affiliated with GL.iNet,
Tailscale or any VPN provider.
