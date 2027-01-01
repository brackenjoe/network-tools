# vpnexit

A second Tailscale exit node on a Linux machine you own, whose clients can
leave only through a WireGuard VPN, from any provider. Your phone picks it in
the Tailscale app like any other exit node, and websites see the VPN.

**The one promise:** when the tunnel is down, broken or missing, no client
packet and no client DNS lookup leaves by your own line. Clients have no
internet until the VPN is back.

The promise is about your line at home. It says nothing about the network the
client is on: with the exit node switched off there, or with "allow local
network access" on, traffic can leave by that network.

It runs beside the machine's normal Tailscale and does not change it, so one
machine can offer both a plain exit node and a VPN one.

It is a variant of the VPN exit node in the author's own setup, described in
[SETUP.md](../SETUP.md): the same design and cut-off rules, rebuilt so that it
installs on a machine that is not his.

Contents: [Before you install](#before-you-install) ·
[Requirements](#requirements) · [Install](#install) · [Use](#use) ·
[Troubleshooting](#troubleshooting) · [Remove](#remove) ·
[How it works](#how-it-works) · [Tests](#tests)

## Before you install

- **What has been tested, and what has not.** These files pass their
  kill-switch test in an Ubuntu 24.04 VM, with a pretend VPN and internet, a
  stand-in for the client, and Tailscale running but not logged in
  ([Tests](#tests)). They have not carried a real client over a real tailnet
  yet. The setup it is a variant of ([SETUP.md](../SETUP.md)) has carried
  real clients on a Raspberry Pi 3, mostly under an earlier form of the
  cut-off rules. With the present rules, one phone has been checked there. It
  has its own, different, install kit.
- **Whoever is root on this machine can see where clients go.** Traffic is in
  the clear there, between Tailscale and the VPN. HTTPS contents stay
  encrypted.
- **Your VPN provider sees what your internet provider otherwise would.**
- **Clients depend on your line at home.** Their download is your upload.
- **IPv6** goes through the VPN only if its file has an IPv6 address and
  `::/0`. Otherwise client IPv6 is blocked.
- **Use this node as an exit node and nothing else.** With Tailscale SSH,
  `tailscale serve` or `funnel`, an app connector, or advertised subnet routes
  switched on for it, Tailscale opens connections itself, by your line, and
  neither cut-off sees them. All are off unless you turn them on;
  `vpnexit-status` fails if one is on.
- **The node's own packets use your line.** Tailscale's encrypted traffic to
  your devices and its servers does not go through the VPN. That is what lets
  devices connect to it directly. Its own name lookups go to the VPN's
  resolver, so log in with the tunnel up. If that resolver does not answer,
  Tailscale can ask its own servers for the names it needs, by your line.
- **The WireGuard key and the node's login are on the disk,** readable by root
  only and not encrypted. Whoever copies the disk can run as this node.

## Requirements

- A Linux machine with systemd and `/usr` merged (Debian 12 or later, Ubuntu
  24.04, Raspberry Pi OS), and root on it.
- Tailscale from its own package.
- `wireguard-tools nftables iproute2 jq curl`, and `flock` and `nsenter`,
  which come with util-linux.
- IPv4 forwarding on. The installer says how if it is off, and does not turn
  it on itself. It also lets the machine route for others on its LAN. With IPv6
  forwarding off as well, the node's own packets use IPv4 only; that works.
- A WireGuard configuration file from your VPN provider, with one peer that
  routes everything (`0.0.0.0/0`), and a DNS address.
- A tailnet whose policy lets your devices use exit nodes.

## Install

From the root of a clone of this repo, on the machine:

    cd vpnexit
    sudo bash install.sh

It checks everything before it writes anything. It does not change your
firewall's rules, your DNS settings or your existing Tailscale. It adds one
nftables table of its own, which forwards one UDP port to the node
([How it works](#how-it-works)). If your firewall drops
forwarded traffic, as ufw and Docker do, it says so: with the exact rules for
ufw, in words for the others.

Give it your VPN's file. It is refused if it holds a command such as `PostUp`,
and deleted once the tunnel works. Import from a directory only you can
write to:

    sudo vpnexit-import FILE.conf

Log the node in, with a name of your choice:

    sudo tailscale --socket=/run/vpnexit/tailscaled.sock up \
      --advertise-exit-node --accept-dns=false --hostname=NAME

Open the link it prints. Then, in the Tailscale admin console, find the
machine, choose Edit route settings and allow it as an exit node. Its key
expires on your tailnet's schedule unless you turn that off there.

    sudo vpnexit-status

should end with `VPN EXIT OK`.

## Use

Pick the node as the exit node on a phone or laptop. **Check it before you
rely on it:** a page that shows your public address should show the VPN's.
Then stop the tunnel and see that the internet stops:

    sudo systemctl stop vpnexit-wg       # clients lose the internet
    sudo systemctl start vpnexit-wg

| to do | run |
|---|---|
| see the state | `sudo vpnexit-status`; `--public` also asks api.ipify.org for the address clients are seen from |
| change server or key | `sudo vpnexit-import NEW.conf`; if it does not connect, the old one is put back |
| apply an edit you made to `/etc/vpnexit/wg.conf` | `sudo systemctl restart vpnexit-wg` |
| change the port, the internal addresses or the MTU | edit `/etc/vpnexit/vpnexit.conf`, then `sudo systemctl restart vpnexit-net` |
| use the node's own Tailscale command | `sudo tailscale --socket=/run/vpnexit/tailscaled.sock ...` |

A Tailscale package update restarts both nodes. Stopping `tailscaled` stops
this one too, and starting it again does not: use
`sudo systemctl start vpnexit-tailscaled`.

## Troubleshooting

| what you see | likely reason |
|---|---|
| `NOT RUNNING (NeedsLogin)` | The node is not logged in: the `tailscale up` line above. |
| The node never comes online, or only through a relay | Your firewall drops forwarded traffic. Run `install.sh` again: it says what it finds. |
| `NO HANDSHAKE` | The VPN does not answer: the server is gone, the key was revoked, or outgoing UDP is blocked. Import another file. |
| Clients connect but nothing loads, tunnel up | Look for `client DNS WRONG`: `sudo systemctl restart vpnexit-wg`. |
| `ROUTING MISSING: ...` or `FIREWALL MISSING: ...` | The named part of that cut-off is gone. The other still holds, with one exception: without `the output chain's final drop`, error messages about client traffic can leave by your line. For that one, or if both kinds show, stop everything with `sudo systemctl stop vpnexit-net`. To put them back: `sudo systemctl restart vpnexit-net`, then `vpnexit-wg`. |
| The node stopped working after a firewall reload | Something ran `nft flush ruleset` and took our table with it. A restart of the `nftables` service puts it back by itself, a reload does not. Nothing leaks; `sudo systemctl restart vpnexit-net` puts it back. |
| `UNSAFE: ... is on` | An option that lets traffic past both cut-offs. Run the command it prints. |
| `not approved as an exit node yet` | Allow it in the admin console, as under [Install](#install). |
| `refused: an earlier import was interrupted` | An import was cut off. It prints the two commands to choose from: go back to the old file, or keep the present one. |
| `a DNS address in 100.64/10 is likely to fail` | Tailscale discards answers from that range. Ask your provider for a resolver outside it. |
| A field in the VPN's file is refused | Only the usual ones are taken. MTU goes in `vpnexit.conf`; delete commands and `Table`. |

## Remove

    sudo /usr/local/lib/vpnexit/uninstall.sh

This keeps your configuration, the WireGuard key and the node's login. Add
`--purge` to delete those too, then remove the machine in the Tailscale admin
console. Firewall rules and the forwarding setting you added yourself stay.

## How it works

    clients -> tailscale0 -> [ namespace vpnexit ] -> wg0 -> VPN      client traffic
                             second tailscaled -> your line           its own packets

A second `tailscaled` runs in its own network namespace. The WireGuard
interface is made outside and moved in, so its encrypted packets leave by your
line while everything inside it leaves by the VPN.

Two cut-offs stand behind that, routing and firewall. In the first three rows
each holds alone; the last row rests on the firewall:

| | routing | firewall |
|---|---|---|
| what a client sends | its own table, which holds the tunnel or "unreachable" | dropped unless it leaves by the tunnel |
| a client's DNS lookup | the VPN's resolver is reached by the tunnel or is unreachable, whatever routes Tailscale holds | port 53 by your line is dropped |
| a website's answer | with no client to go to, it is discarded | dropped unless it leaves for a client |
| what the machine itself writes about client traffic, such as an error message | with the tunnel's address on it, it goes by the tunnel | by your line goes only what the node began there, or an answer to what came in there |

DNS has its own row because Tailscale answers clients' lookups itself, so they
are not forwarded packets. The last row is there because the kernel answers
some packets on its own: a website's oversized packet draws an error message
that names the website. Routing takes only the errors that carry the tunnel's address. The
rest, such as "host unreachable" while the tunnel is down, are stopped by the
firewall alone.

The second `tailscaled` has a private `/etc`. Its resolver is the VPN's, and a
change to the machine's own `/etc/resolv.conf` does not reach it.

On the host it adds one nftables table, `inet vpnexit`: it forwards one UDP port
in and lets the node's own packets out. It drops nothing.

## Tests

From the `vpnexit` directory:

    bash test/unit.sh                              # offline, no root
    sudo bash test/killswitch.sh --throwaway       # only in a VM you will delete

The second one changes the machine and refuses to start where the machine has a
route to the internet. A route to a local network only is not noticed. It installs vpnexit, sends TCP, UDP, ICMP and DNS (over UDP and TCP) from a stand-in client
over IPv4 and IPv6, has the pretend website and VPN server send things no
client asked for, breaks the tunnel in every way it knows, takes each cut-off
away on its own and restarts things while the client is sending. It then asks
for a reboot, twice, and carries on after each.
Leaks are looked for with packet counters at both ends of the line and with a
capture, and in every measurement a packet on the line that the test cannot
name fails the run. It also takes both cut-offs away on purpose: if that leak is not seen,
the run fails.

It cannot show a real client on a real tailnet, or Tailscale's own firewall
rules and DNS once logged in, what the options under
[Before you install](#before-you-install) let past, Debian or Raspberry Pi OS, or
firewalld and Docker.

## Licence

GPL-3.0-or-later. See [LICENSE](../LICENSE). Not affiliated with Tailscale or
any VPN provider.
