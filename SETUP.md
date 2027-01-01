# The setup these tools come from

Both tools in this repo come from one working setup, described here: exitsel
was built for it, and vpnexit is a variant of one part of it. The setup is a
Raspberry Pi at an office that offers two Tailscale exit nodes, one plain and one
through Proton VPN, and a GL.iNet travel router that switches between them
with one tap. It is one person's setup, written down so you can copy the
parts you want.

    on the road                        at the office: Raspberry Pi 3

    phone, laptop ---------+
      with Tailscale       |           +-- exit node "office" --> office line --> internet
                           +- tailnet -+
    GL.iNet travel router -+           +-- exit node "vpn" --> WireGuard, over the
      exitsel: Off | office | vpn           office line --> Proton VPN --> internet
      ^
      | Wi-Fi
    any other device

## The parts

| part | what it does |
|---|---|
| A Raspberry Pi 3 Model B at the office, on Ethernet | Runs Tailscale twice. The first is an ordinary exit node: traffic leaves by the office line and looks like the office. The second runs in its own network namespace and sends its clients only through a WireGuard tunnel to Proton VPN. |
| Tailscale | Connects everything. Each device picks an exit node in its own Tailscale app: none, the office one, or the VPN one, and can change at any time. |
| Proton VPN | The way out for the second node. A plain WireGuard configuration file from the Proton account, one server. Any provider that gives you such a file would do. |
| A GL.iNet Mudi 7 travel router (GL-E5800) | On the tailnet with GL.iNet's built-in Tailscale. Every device on its Wi-Fi leaves by the exit node the router is set to, without running Tailscale itself. |
| [exitsel](exitsel/README.md) | A page on the router with one button per choice, so switching takes one tap and no admin password. |

## Why two exit nodes and not one with a switch

The choice is then per device, in the app each device already has, and nothing
needs to be run on the Pi to change it. A phone can use the VPN node while a
laptop uses the office one. The plain node was not touched by adding the second.

The router is the one place where a switch was wanted: it sets the exit node
for everything on its Wi-Fi, including devices that do not run Tailscale and
cannot choose for themselves. That is what exitsel is for.

## How vpnexit relates to it

[vpnexit](vpnexit/README.md) is a variant of the Pi's second node: the same
design, rebuilt so that it can be installed on someone else's machine.

| | the Pi's own kit | vpnexit |
|---|---|---|
| names | tied to one machine and one provider | neutral, any WireGuard provider |
| the host's firewall | replaces the machine's firewall file | adds one table of its own, changes nothing else |
| the node's DNS setting | a file mounted over the system's, which needed a change to the machine's network settings to stay in place | a private `/etc` for the second Tailscale, nothing to set on the machine |
| the cut-offs for client traffic and DNS | the same rules | the same rules |
| installer and status check | written for the one machine | rewritten for any |
| uninstaller, settings file | none | new |

So the Pi is evidence for the design, with real phones and laptops. The
cut-off rules were tightened on 31 December 2026 and 1 January 2027. Since
then the Pi has been checked with one phone, which showed the VPN's address;
the tunnel-down test below was made before that and has not been repeated
there. vpnexit's own files have run only in a test VM. Its README says what
has and has not been shown.

## What it took to make it work

**In the tailnet's policy.** A custom policy with no grant to
`autogroup:internet` lets nobody use an exit node. Add one for your devices,
and one for the router if it carries a tag. That grant covers every approved
exit node in the tailnet; it cannot pick one by name. Each node is also
approved as an exit node in the admin console. The two nodes carry a tag of
their own, so other rules can say who may reach the nodes themselves.

**On the Pi.** Forwarding on for IPv4 and IPv6. Key expiry off for both
nodes, or each drops off the tailnet when its login runs out. `--accept-dns=false` on
both. A good power supply: on a weak one the Pi throttled to half speed.

**On the router.** These are GL.iNet panel settings on firmware 4.10.4, found
the hard way:

- IP Masquerading on in the Tailscale page. Without it, and without the
  router's routes approved in the tailnet, devices behind the router got no
  internet through an exit node.
- DNS set to a public resolver, encrypted, with "Allow Custom DNS to Override
  VPN DNS" on. With the default setting, lookups went to the upstream
  network's DNS server in the clear even with an exit node on.
- Choosing an exit node in GL.iNet's own panel turned "Advertise WAN Subnets"
  and "Advertise LAN Subnets" back on each time. exitsel does not.
- No cloud account bound to the router.

## What was measured

On a Raspberry Pi 3 Model B, with Starlink as the office's line. **The speeds
below are that line's, not the setup's:** everything a client downloads
through an exit node is an upload for the office, and Starlink's upload was
mostly 5 to 19 Mbps in a single stream, more with several at once. The Pi,
the exit node and Proton were not the limit. On another provider the figures
will differ. Measured 19 to 21 December 2026, before the cut-off rules were
tightened.

| | result |
|---|---|
| Is a Pi 3 enough? | Yes. With a client pulling 40 Mbps at its peak through Tailscale and Proton together, load peaked at 1.29 on four cores. |
| Download through either node, from the road | Mostly 10 to 19 Mbps: Starlink's upload at the office. About 5 on a busy afternoon, 32 at best, and one unexplained run under 3. |
| Upload through either node | 1 to 3 Mbps a stream, far below what the links carried without an exit node. The cause is not settled: probably the long path, which crosses Starlink a second time at the office, and not the Pi or Proton, which showed no cost of their own. Send large uploads with the exit node off. |
| What Proton costs on top of the plain node | Nothing that showed. |
| Public address on the VPN node | Proton's, for IPv4; IPv6 not reachable, since the Proton file in use has no IPv6. |
| DNS on the VPN node | A test site listed 24 resolvers: 12 of Proton's and 12 at a hosting company, probably Proton's too. None was the office line's or a public resolver. |
| Tunnel taken away for two minutes with a client sending | The client had no internet. A capture of the node's link to the office line, for 118 seconds of that, showed none of the sites it tried, only Tailscale's own traffic and local discovery. |
| A switch on the router, from exitsel | Settled in under 5 seconds. |
| The router behind a second NAT, on another network | Still reached the Pi by a direct path, not a relay. |

## Things to know before copying it

- Whoever is root on the Pi can see where every client goes. Keep that
  machine to yourself.
- If the office loses power or its line, both exit nodes are gone.
- The Pi's disk holds the VPN key and both nodes' logins, unencrypted. A
  copy of the disk is a copy of both exit nodes.
- A device with two ways out fools any test. A laptop on the router's Wi-Fi
  and on an Ethernet cable showed the office's address whatever the router was
  set to. Test from a device whose only connection is the one under test.
- With the router on the office network, "Off" and the office node show the
  same address. Only the VPN node tells you a switch worked.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE). Not affiliated with Tailscale,
GL.iNet, Proton or Raspberry Pi.
