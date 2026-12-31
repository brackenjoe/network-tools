# network-tools

Small tools for running your own network gear: routers, exit nodes and the
paths between them. Each tool sits in its own directory with its own
installer and tests, and works without the others.

| tool | what it does | runs on |
|---|---|---|
| `exitsel/` | A page on a GL.iNet travel router with one button per Tailscale exit node, so anyone on its LAN can change where traffic leaves without opening the admin panel. | GL.iNet firmware with its built-in Tailscale; tried on one model, below |

## exitsel

GL.iNet's panel can set a Tailscale exit node, but it takes the admin
password and several screens. This is one page with one button per choice.
It shows which choice is set, whether that node is online, and the public
address your device leaves by. It follows your device's light or dark
setting and is sized for a phone.

It is for someone who carries a travel router and has more than one way out,
say a node at home and one behind a VPN provider, and wants to change between
them from a phone.

Contents: [Before you install](#before-you-install) ·
[Requirements](#requirements) · [Install](#install) ·
[Use](#use) · [Troubleshooting](#troubleshooting) ·
[Remove](#remove) · [How it works](#how-it-works) · [Tests](#tests)

**Tried on one router:** a GL-E5800 (Mudi 7) on firmware 4.10.4. It calls
GL.iNet's own scripts, `/usr/bin/ts_killswitch` and
`/usr/bin/gl_tailscale`, and any firmware upgrade or other model may differ.
The installer refuses if either is missing.

### Before you install

- **There is no password or PIN.** Any device on the router's LAN can switch
  the exit node, or switch it off. If that is not acceptable on your network,
  do not install this.
- **Off means off.** With no exit node, traffic and DNS lookups leave by the
  router's own uplink.
- **On does not cover everything.** This tool only picks the exit node; what
  goes through it is up to the firmware. On the router it was tried on, with
  the default DNS setting, lookups went to the upstream network's DNS server
  in the clear even with an exit node on. The fix was in GL.iNet's panel,
  under Network, DNS: set Manual or Encrypted DNS to a public resolver and
  turn on "Allow Custom DNS to Override VPN DNS". Test yours with a DNS leak
  check. Devices could also still reach the upstream network itself, and by
  the vendor's scripts the guest and IoT networks bypass the exit node.
- **Expect no internet when the chosen node is down.** GL.iNet's scripts add
  a kill switch that blocks LAN traffic the exit node cannot carry. This is
  from reading them, not from a test. Press Off, or use the panel, to get
  back.
- **A switch interrupts traffic.** GL.iNet's script restarts Tailscale, and
  with it the firewall and DNS.
- **It is plain HTTP**, on the LAN address only, port 8480. It does not
  listen on the uplink, the guest network or the tailnet; that a device there
  cannot reach the LAN address either is up to the router's firewall, which
  refuses it by default in OpenWrt. The exception: if
  you advertise the router's LAN to your tailnet and approve the route, a
  device on the tailnet can reach that address too. GL.iNet's panel can turn
  its Advertise switches on when you choose an exit node there, so look.
- **The page calls one outside service.** Your browser asks
  `https://api.ipify.org` for its public address each time the page loads or
  comes back into view, and after each switch.

### Requirements

- A GL.iNet router whose firmware has Tailscale built in, with
  `/usr/bin/ts_killswitch` and `/usr/bin/gl_tailscale`.
- `timeout`, `flock` and `jsonfilter` on it. The installer refuses if one is
  missing.
- ssh access to it as root, from its LAN.
- Tailscale enabled in GL.iNet's panel, and at least one exit node approved in
  your tailnet.

Turn on IP Masquerading in the panel's Tailscale page too, unless your
tailnet has approved the router's routes: without one or the other, devices
behind the router get no internet through an exit node. Set an exit node once
from the panel and check that it works before you add this.

### Install

From the root of a clone of this repo, copy the directory to the router and
run the installer there as root. Put your router's LAN address in place of
`ROUTER`:

    tar czf exitsel.tgz exitsel
    ssh root@ROUTER "tar xzf - -C /tmp" < exitsel.tgz
    ssh root@ROUTER "sh /tmp/exitsel/install.sh"

PowerShell has no `<`; there, run the second line as
`cmd /c "ssh root@ROUTER ""tar xzf - -C /tmp"" < exitsel.tgz"`.

Then edit `/etc/exitsel.conf` on the router (`vi` is there). It already has
the Off line; add one line per exit node, so that it reads:

    # id|label|ip
    off|Off|
    home|Home|<the node's Tailscale IPv4 address>

`id` is 1 to 16 characters from `a-z 0-9 _ -`, each used once, and not `other`. `label` is the
button's text, up to 40 characters. `ip` is the node's address as `tailscale status` lists
it; left empty, after the second `|`, it means no exit node. A line that does
not fit is not offered, and the page names its number. The address itself is
not checked against your tailnet, so a wrong one should leave the LAN with no
internet until you go back to Off.

The file is read on every request, so there is nothing to restart.
Installing again leaves an existing file as it is.

If you change the router's LAN address, run `/etc/init.d/exitsel restart` or
reboot: the page is bound to the old one until then.

### Use

Open `http://ROUTER:8480/` from a device on the router's own network. Use the
address, not a hostname: the script refuses requests by any other name, as
explained below. A browser's "add to home screen" makes it one tap away.

The buttons are greyed out for the first second after the page appears or
comes back to the front; "How it works" says why. Then press one and wait. On
the router it was tried on, a switch settled in under 5 seconds. The page
follows it and gives up after 90. A second switch, from any device, is refused
until GL.iNet's scripts have finished the first, or for 90 seconds at most. A
switch goes on if you close the page.

Then check it: "Leaving by" should show the exit node's public address. Do
this once for each node before you rely on it.

### Troubleshooting

| what you see | likely reason |
|---|---|
| The page does not load, or ssh to the router times out | Your device is on another network, such as the one the router itself is joined to. Join the router's own Wi-Fi. If the device runs Tailscale with its own exit node, allow local network access or set that exit node to None. |
| The node is selected and online, but your public address does not change | Your device has a second way out: an Ethernet cable, a dock, mobile data, or its own Tailscale exit node. Test from a device whose only connection is the router. |
| Off and a node at home show the same address | The router is on your home network, so both leave by the same line. Test with a node somewhere else. |
| "refused: bad Host" | The page was opened by a name. Use the LAN address. |
| "exitsel.conf: line N is not valid" | That line does not fit `id\|label\|ip`, or repeats an id. It is left out until you fix it. |
| "Set outside this page to ..." | The exit node was chosen in GL.iNet's panel and is not in `/etc/exitsel.conf`. |
| No internet after a switch, or "timed out after 90 s" | The node is down, its address is wrong in `/etc/exitsel.conf`, or IP Masquerading is off. Reload the page if the buttons are greyed out, then press Off. |
| "failed: a switch is already running" | Another switch, from this page or another device, has not finished. Wait a few seconds and press again. |
| "status could not be read" | Tailscale answered, but its state was not in the answer. The switch itself may have worked: check "Leaving by". |
| `ubus call service delete ... (Not found)` during install | Harmless: the installer restarts a service that was not running yet. |

Each switch is written to the router's log with the address that asked for
it, and so is a GL.iNet script that failed: `logread | grep exitsel`.

### Remove

    ssh root@ROUTER "sh /usr/share/exitsel/uninstall.sh"

This keeps `/etc/exitsel.conf`; add `--purge` after `uninstall.sh` to remove
that too. The exit node stays as last set.

### How it works

`install.sh` adds a second `uhttpd`, bound to the LAN address, that serves
one page and one CGI script. A switch does what the panel does: it writes
`tailscale.settings.exit_node_ip` with `uci`, runs `ts_killswitch`, then
starts `gl_tailscale restart`. It does so in a process of its own, because the
web server kills the script when the browser disconnects, and one at a time,
because GL.iNet's restart has no lock. The panel's own changes do not take that
lock.

The page sends an `id`, never an address, and the script accepts only an id
in `/etc/exitsel.conf`.

A website open in a browser on your LAN could try to use the page. These
checks are there to stop that:

- Every request to the script must name the router by the LAN address and
  port it arrived on. A site that points its own hostname at your router (DNS
  rebinding) is refused.
- A switch must carry the content type `application/x-exitsel`, which a
  browser will not send to another site without asking first, and the script
  never grants it. An `Origin` header, when present, must be the page's own.
- The page does nothing when it is shown inside another page, so a site
  cannot hide it in a frame and borrow your click. A site can also swap the
  page into a popup between the two clicks of a double-click; for that, the
  buttons take no click until the page has been in front of you for a second.
  This makes a borrowed click harder, not impossible: a site that keeps you
  clicking for longer could still time it.

These checks are against websites. They do nothing against a device on your
LAN, which can send any request it likes.

### Not tried on a router

- Keeping it across a firmware upgrade. `install.sh` adds an entry in
  `/lib/upgrade/keep.d` for this.
- Reaching the page from the guest network or the uplink. The firewall has to
  refuse both, as above.
- The refusal of a framed page, and the one-second wait against a borrowed
  click. Both are covered by the tests, in Chromium.

### Tests

    sh exitsel/test.sh

This runs offline, with stand-ins for `uci`, `tailscale` and GL.iNet's
scripts. It needs `busybox`, `python3` and `flock`, and uses `shellcheck` if
it is there. The page is checked in Chromium when Node can find Playwright
(set `NODE_PATH`); otherwise that part is skipped and says so.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE). Not affiliated with GL.iNet or
Tailscale.
