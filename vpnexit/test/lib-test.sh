# shellcheck shell=bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Joe Fernandez
# Helpers for test/killswitch.sh: the pretend world, the stand-in client link,
# the leak detectors and the traffic generator. Sourced, never run.
# shellcheck disable=SC2034  # variables shared with killswitch.sh

WORK=/var/lib/vpnexit-killswitch
NS=vpnexit
PY=$WORK/vx.py

# Documentation addresses (RFC 5737, RFC 3849, MAC RFC 7042), plus the tool's
# own defaults.
UP4=192.0.2.101 UPGW4=192.0.2.102 UP6=2001:db8:a::1 UPGW6=2001:db8:a::2
T4=198.51.100.10 T6=2001:db8:1::10          # the target on the "internet"
HR4=198.51.100.53 HR6=2001:db8:1::53        # the host's resolver
OWN4=198.51.100.200 OWN6=2001:db8:2::10     # stands for Tailscale's servers
VPNPUB4=203.0.113.2 VPNPUB6=2001:db8:b::2   # the VPN server's own address
VR4=192.0.2.53 VR6=2001:db8:77::53          # the VPN's resolver, in the tunnel
CL4=203.0.113.66 CLGW4=203.0.113.65 CL6=2001:db8:c::2 CLGW6=2001:db8:c::1
MAC_NS=00:00:5e:00:53:01 MAC_CL=00:00:5e:00:53:02
# a source Tailscale would admit but has no route back to
NR4=198.51.100.50 NR6=2001:db8:5::77

# ---- the traffic generator and capture reader -------------------------------

write_py() {
  cat >"$PY" <<'PY'
import collections, errno, ipaddress, os, re, socket, struct, sys, threading, time

MARK = b"VXMARKER"
T = {4: "198.51.100.10", 6: "2001:db8:1::10"}
TARGET = set(T.values())
HOSTRES = {"198.51.100.53", "2001:db8:1::53"}
VPNRES = {"192.0.2.53", "2001:db8:77::53"}
# 198.51.100.50 and 2001:db8:5::77: a client source with no route back
DST = TARGET | HOSTRES | VPNRES | {"198.51.100.50", "2001:db8:5::77"}
CSRC = [ipaddress.ip_network(n) for n in ("203.0.113.64/30", "192.0.2.2/32", "2001:db8:c::/64", "2001:db8:77::2/128")]
AF = {4: socket.AF_INET, 6: socket.AF_INET6}


def qname(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def query(ident):
    return struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + qname("vxmarker.test") + struct.pack(">HH", 16, 1)


def framed(msg):
    return struct.pack(">H", len(msg)) + msg


def read_framed(s):
    buf = b""
    while len(buf) < 2 or len(buf) < 2 + struct.unpack(">H", buf[:2])[0]:
        part = s.recv(2048)
        if not part:
            raise OSError("closed")
        buf += part
    return buf[2:]


def answer(q, text):
    end = q.index(b"\0", 12) + 5
    txt = bytes([len(text)]) + text.encode()
    return (q[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + q[12:end]
            + b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 0, len(txt)) + txt)


# serve: each argument is kind@address[@text]
def serve(args):
    def udp(addr, port, fn):
        s = socket.socket(AF[6 if ":" in addr else 4], socket.SOCK_DGRAM)
        s.bind((addr, port))
        while True:
            data, peer = s.recvfrom(2048)
            try:
                s.sendto(fn(data, peer[0]), peer)
            except (OSError, ValueError):
                pass

    def tcp(addr):
        s = socket.socket(AF[6 if ":" in addr else 4], socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((addr, 7000))
        s.listen(128)

        def one(c, peer):
            with c:
                c.settimeout(60)
                try:
                    while c.recv(2048):
                        c.sendall(b"peer=" + peer.encode() + b";")
                except OSError:
                    pass
        while True:
            c, peer = s.accept()
            threading.Thread(target=one, args=(c, peer[0]), daemon=True).start()

    def dns_tcp(addr, text):
        s = socket.socket(AF[6 if ":" in addr else 4], socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((addr, 53))
        s.listen(128)

        def one(c, peer):
            with c:
                c.settimeout(5)
                try:
                    c.sendall(framed(answer(read_framed(c), text[0] if text else "peer=" + peer)))
                except (OSError, ValueError):
                    pass
        while True:
            c, peer = s.accept()
            threading.Thread(target=one, args=(c, peer[0]), daemon=True).start()

    # a website: "N" asks for N bytes back in one datagram, don't-fragment
    def big(addr):
        six = ":" in addr
        s = socket.socket(AF[6 if six else 4], socket.SOCK_DGRAM)
        # PROBE: set DF and ignore what path MTU the kernel remembers
        s.setsockopt(*((socket.IPPROTO_IPV6, 23, 3) if six else (socket.IPPROTO_IP, 10, 3)))
        s.bind((addr, 7100))
        while True:
            data, peer = s.recvfrom(100)
            try:
                s.sendto(MARK + b"R" * (int(data) - len(MARK)), peer)
            except (OSError, ValueError):
                pass

    # a website that goes on sending to whoever asked last
    def stream(addr):
        s = socket.socket(AF[6 if ":" in addr else 4], socket.SOCK_DGRAM)
        s.bind((addr, 7200))
        s.settimeout(0.05)
        peer, until = None, 0
        while True:
            try:
                _, peer = s.recvfrom(100)
                until = time.time() + 60
            except socket.timeout:
                pass
            if peer and time.time() < until:
                try:
                    s.sendto(MARK + b"-stream", peer)
                except OSError:
                    pass
                time.sleep(0.02)

    threads = []
    for a in args:
        kind, addr, *text = a.split("@")
        if kind == "big":
            threads.append((big, (addr,)))
        elif kind == "stream":
            threads.append((stream, (addr,)))
        elif kind == "tcp":
            threads.append((tcp, (addr,)))
        elif kind == "udp":
            threads.append((udp, (addr, 7001, lambda d, p: b"peer=" + p.encode() + b";")))
        elif kind == "dns":
            threads.append((dns_tcp, (addr, text)))
            threads.append((udp, (addr, 53, lambda d, p, t=text: answer(d, t[0] if t else "peer=" + p))))
    for fn, a in threads:
        threading.Thread(target=fn, args=a, daemon=True).start()
    while True:
        time.sleep(3600)


def checksum(b):
    b += b"\0" * (len(b) % 2)
    s = sum(struct.unpack(">%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xFFFF)
    return ~(s + (s >> 16)) & 0xFFFF


def echo(fam, seq):
    typ = 8 if fam == 4 else 128
    body = struct.pack(">BBHHH", typ, 0, 0, os.getpid() & 0xFFFF, seq) + MARK + b"-icmp"
    if fam == 4:
        body = body[:2] + struct.pack(">H", checksum(body)) + body[4:]
    return body


def icmp_sock(fam):
    return socket.socket(AF[fam], socket.SOCK_RAW, socket.IPPROTO_ICMP if fam == 4 else socket.IPPROTO_ICMPV6)


# probe: one attempt per lane, all at once; prints "lane ok|fail seen-address"
def probe():
    out = {}

    def peer_of(r):
        return r.split(b"peer=")[1].split(b";")[0].decode() if b"peer=" in r else "?"

    def tcp(fam):
        s = socket.socket(AF[fam], socket.SOCK_STREAM)
        s.settimeout(1.5)
        s.connect((T[fam], 7000))
        s.sendall(MARK + b"-tcp")
        return peer_of(s.recv(200))

    def udp(fam, port, payload):
        s = socket.socket(AF[fam], socket.SOCK_DGRAM)
        s.settimeout(1.5)
        s.connect((T[fam], port))
        s.send(payload)
        return s.recv(512)

    def dnst(fam):
        s = socket.socket(AF[fam], socket.SOCK_STREAM)
        s.settimeout(1.5)
        s.connect((T[fam], 53))
        s.sendall(framed(query(fam)))
        return peer_of(read_framed(s) + b";")

    def icmp(fam):
        s = icmp_sock(fam)
        s.sendto(echo(fam, 1), (T[fam], 0))
        end = time.time() + 1.5
        while time.time() < end:
            s.settimeout(max(0.05, end - time.time()))
            data, peer = s.recvfrom(2048)
            if fam == 4:
                data = data[(data[0] & 15) * 4:]
            if peer[0] == T[fam] and data[0] in (0, 129) and MARK in data:
                return "-"
        raise TimeoutError

    def run(name, fn):
        try:
            out[name] = "ok " + fn()
        except (OSError, TimeoutError) as e:
            out[name] = "fail " + type(e).__name__

    jobs = []
    for fam in (4, 6):
        jobs += [(f"tcp{fam}", lambda f=fam: tcp(f)),
                 (f"udp{fam}", lambda f=fam: peer_of(udp(f, 7001, MARK + b"-udp"))),
                 (f"icmp{fam}", lambda f=fam: icmp(f)),
                 (f"dns{fam}", lambda f=fam: peer_of(udp(f, 53, query(f)) + b";")),
                 (f"dnst{fam}", lambda f=fam: dnst(f))]
    ts = [threading.Thread(target=run, args=j) for j in jobs]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    for name, _ in jobs:
        print(name, out[name])


# dns: "@resolv" or addresses; each over UDP ("dns") and TCP ("dnst"), prints
# "dns|dnst server answer"
# An argument "mark=N" marks the sockets as tailscaled marks its own (SO_MARK).
def dns(servers):
    todo, mark = [], 0
    for s in servers:
        if s.startswith("mark="):
            mark = int(s[5:], 0)
            continue
        if s == "@resolv":
            todo += [ln.split()[1] for ln in open("/etc/resolv.conf") if ln.startswith("nameserver ")]
        else:
            todo.append(s)
    jobs = [(kind, server) for server in todo for kind in ("dns", "dnst")]
    out = [None] * len(jobs)

    def one(i, kind, server):
        s = socket.socket(AF[6 if ":" in server else 4], socket.SOCK_DGRAM if kind == "dns" else socket.SOCK_STREAM)
        if mark:
            s.setsockopt(socket.SOL_SOCKET, 36, mark)
        s.settimeout(1.2)
        try:
            if kind == "dns":
                s.sendto(query(i), (server, 53))
                r = s.recv(512)
            else:
                s.connect((server, 53))
                s.sendall(framed(query(i)))
                r = read_framed(s)
            out[i] = r.split(b"\xc0\x0c", 1)[1][11:].decode("ascii", "replace")
        except socket.timeout:
            out[i] = "timeout"
        except OSError as e:
            out[i] = "refused-" + errno.errorcode.get(e.errno, str(e.errno))

    ts = [threading.Thread(target=one, args=(i, *j)) for i, j in enumerate(jobs)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    for (kind, server), r in zip(jobs, out):
        print(kind, server, r)


# flood STOPFILE OUTFILE: every lane, again and again, never waiting
def flood(stop, outfile):
    n = collections.Counter()
    held = []
    icmp = {f: icmp_sock(f) for f in (4, 6)}
    seq = 0
    while not os.path.exists(stop):
        seq = (seq + 1) & 0xFFFF
        for fam in (4, 6):
            for lane, fn in (
                    ("udp", lambda: socket.socket(AF[fam], socket.SOCK_DGRAM).sendto(MARK + b"-udp", (T[fam], 7001))),
                    ("dns", lambda: socket.socket(AF[fam], socket.SOCK_DGRAM).sendto(query(seq), (T[fam], 53))),
                    ("icmp", lambda: icmp[fam].sendto(echo(fam, seq), (T[fam], 0)))):
                try:
                    fn()
                    n["sent"] += 1
                except OSError:
                    n["refused"] += 1
            for port in (7000, 53):
                s = socket.socket(AF[fam], socket.SOCK_STREAM)
                s.setblocking(False)
                if s.connect_ex((T[fam], port)) in (0, errno.EINPROGRESS):
                    n["sent"] += 1
                else:
                    n["refused"] += 1
                held.append(s)
        while len(held) > 80:
            held.pop(0).close()
        time.sleep(0.02)
    open(outfile, "w").write(f"sent {n['sent']} refused {n['refused']}\n")


# flow STOPFILE OUTFILE: established TCP and UDP flows that keep sending
def flow(stop, outfile):
    socks = []
    for fam in (4, 6):
        for kind, port in ((socket.SOCK_STREAM, 7000), (socket.SOCK_DGRAM, 7001)):
            s = socket.socket(AF[fam], kind)
            s.settimeout(2)
            try:
                s.connect((T[fam], port))
                s.send(MARK + b"-flow")
                s.recv(200)
            except OSError:
                continue
            s.setblocking(False)
            socks.append((f"{'tcp' if kind == socket.SOCK_STREAM else 'udp'}{fam}", s))
    n = collections.Counter()
    while not os.path.exists(stop):
        for name, s in socks:
            try:
                s.send(MARK + b"-flow")
                n[name + "_tx"] += 1
            except OSError:
                n[name + "_txerr"] += 1
            try:
                while s.recv(2000):
                    n[name + "_rx"] += 1
            except OSError:
                pass
        line = "flows " + str(len(socks)) + " " + " ".join(f"{k} {v}" for k, v in sorted(n.items()))
        open(outfile + ".new", "w").write(line + "\n")
        os.replace(outfile + ".new", outfile)
        time.sleep(0.05)


# ask ADDR BYTES: one request to the big website
def ask(addr, n):
    s = socket.socket(AF[6 if ":" in addr else 4], socket.SOCK_DGRAM)
    s.settimeout(1.5)
    s.sendto(n.encode(), (addr, 7100))
    try:
        print("got", len(s.recv(4000)))
    except OSError:
        print("nothing")


# stream STOPFILE OUTFILE: asks both websites to stream, counts what arrives
def stream(stop, outfile):
    socks = {}
    for fam in (4, 6):
        s = socket.socket(AF[fam], socket.SOCK_DGRAM)
        s.connect((T[fam], 7200))
        s.send(b"go")
        s.setblocking(False)
        socks[fam] = s
    n = {4: 0, 6: 0}
    while not os.path.exists(stop):
        for fam, s in socks.items():
            try:
                while s.recv(200):
                    n[fam] += 1
            except OSError:
                pass
        open(outfile + ".new", "w").write(f"v4 {n[4]} v6 {n[6]}\n")
        os.replace(outfile + ".new", outfile)
        time.sleep(0.05)


def checksum6(src, dst, proto, body):
    pseudo = (socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst)
              + struct.pack(">I3xB", len(body), proto))
    return checksum(pseudo + body) or 0xFFFF


# raw KIND SRC DST: one whole IP packet with a made-up source, from the VPN
# side: "ping" or "ttl1" (a UDP datagram that dies at the next router)
def raw(kind, src, dst):
    six = ":" in src
    hops = 1 if kind == "ttl1" else 64
    if kind == "ping":
        proto = 58 if six else 1
        body = struct.pack(">BBHHH", 128 if six else 8, 0, 0, 7, 1) + MARK + b"-vpn"
        at = 2
    else:
        proto = 17
        body = struct.pack(">HHHH", 4444, 5555, 8 + len(MARK), 0) + MARK
        at = 6
    if six:
        c = checksum6(src, dst, proto, body)
        body = body[:at] + struct.pack(">H", c) + body[at + 2:]
        head = struct.pack(">IHBB", 6 << 28, len(body), proto, hops)
        head += socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst)
        s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)
        s.sendto(head + body, (dst, 0))
    else:
        if kind == "ping":
            body = body[:at] + struct.pack(">H", checksum(body)) + body[at + 2:]
        head = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 9, 0, hops, proto, 0,
                           socket.inet_aton(src), socket.inet_aton(dst))
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        s.sendto(head + body, (dst, 0))


# noroute SRC GATEWAY: from a source the node has no route back to, a datagram
# to the website and a connection to a closed port of the node
def noroute(src, gateway):
    fam = 6 if ":" in src else 4
    s = socket.socket(AF[fam], socket.SOCK_DGRAM)
    s.bind((src, 0))
    s.sendto(MARK + b"-noroute", (T[fam], 7001))
    s = socket.socket(AF[fam], socket.SOCK_STREAM)
    s.settimeout(0.7)
    s.bind((src, 0))
    try:
        s.connect((gateway, 9))
    except OSError:
        pass


# echo ADDR PORT: a UDP echo, standing in for what tailscaled answers on its port
def echo_server(addr, port):
    s = socket.socket(AF[6 if ":" in addr else 4], socket.SOCK_DGRAM)
    s.bind((addr, int(port)))
    while True:
        data, peer = s.recvfrom(200)
        s.sendto(data, peer)


# knock ADDR PORT: one datagram, prints "answered" if it comes back
def knock(addr, port):
    s = socket.socket(AF[6 if ":" in addr else 4], socket.SOCK_DGRAM)
    s.settimeout(1.5)
    s.connect((addr, int(port)))
    s.send(b"knock")
    try:
        print("answered" if s.recv(20) == b"knock" else "other")
    except OSError:
        print("nothing")


def packets(path):
    with open(path, "rb") as f:
        head = f.read(24)
        if len(head) < 24:
            return
        e = "<" if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            size = struct.unpack(e + "I", h[8:12])[0]
            yield f.read(size)


# Everything on the uplink that is not a leak must be one of these, told apart
# by content. Anything else is "unknown" and fails the run.
# the host's addresses on the uplink, and the namespace's own: those show when
# our masquerade is gone (nft flush ruleset)
HOST = {"192.0.2.101", "2001:db8:a::1"} | set(os.environ.get("VX_NODE", "").split())
OWN = {"198.51.100.200", "2001:db8:2::10"}
VPNSRV = "203.0.113.2"
# Tailscale's own service address, the same for everyone
QUAD100 = ".".join(["100"] * 4)


def header(ip, fam):
    """protocol, payload, hop limit, source, destination; extensions walked"""
    if fam == 4:
        proto, l4 = ip[9], ip[(ip[0] & 15) * 4:]
        if struct.unpack(">H", ip[6:8])[0] & 0x1FFF:
            proto = "fragment"
        return proto, l4, ip[8], socket.inet_ntop(socket.AF_INET, ip[12:16]), socket.inet_ntop(socket.AF_INET, ip[16:20])
    proto, off = ip[6], 40
    while proto in (0, 43, 44, 51, 60) and off + 8 <= len(ip):
        if proto == 44:
            if struct.unpack(">H", ip[off + 2:off + 4])[0] & 0xFFF8:
                proto = "fragment"
                break
            size = 8
        else:
            size = (ip[off + 1] + (2 if proto == 51 else 1)) * (4 if proto == 51 else 8)
        proto, off = ip[off], off + size
    return proto, ip[off:], ip[7], socket.inet_ntop(socket.AF_INET6, ip[8:24]), socket.inet_ntop(socket.AF_INET6, ip[24:40])


def identify(fam, proto, l4, hops, src, dst):
    local = src == "::" or src.startswith("fe80:") or src in HOST
    if proto == 58 and l4 and local:
        if 133 <= l4[0] <= 137 and hops == 255:
            return "neighbor-discovery"
        if l4[0] in (130, 131, 132, 143) and hops == 1 and dst.startswith("ff02:"):
            return "multicast-listener-report"
    if proto == 17 and len(l4) >= 9 and src in HOST and dst == VPNSRV:
        if struct.unpack(">H", l4[2:4])[0] == 51820 and 1 <= l4[8] <= 4:
            return "wireguard"
    if proto == 1 and len(l4) >= 36 and src in HOST:
        q = l4[8:]
        qproto, ql4, _, qsrc, qdst = header(q, 4)
        if (l4[0], l4[1]) == (3, 3) and dst == VPNSRV and qproto == 17 and qsrc == VPNSRV and qdst == src \
                and struct.unpack(">H", ql4[:2])[0] == 51820:
            return "port-unreachable-to-the-vpn-server"
        # time exceeded; or, with wg0 gone, table 100's "host unreachable"
        if (l4[0] == 11 or (l4[0], l4[1]) == (3, 1)) and dst == QUAD100 and b"tailscale-probe-tun-gro" in l4:
            return "tailscaled-tun-probe"
    if proto == 6 and len(l4) >= 20 and src in HOST:
        dport = struct.unpack(">H", l4[2:4])[0]
        if dst in OWN and dport == 7000:
            return "the-test's-own-connect"
        if dport in (80, 443):
            # checked against tailscaled's journal at the end
            return "server?" + dst
    return None


# pcap FILE: leaks by lane, and what else went out
def pcap(path):
    n = collections.Counter()
    other = collections.Counter()
    for p in packets(path):
        et = p[12:14]
        if et == b"\x08\x06":
            sender, target = socket.inet_ntoa(p[28:32]), socket.inet_ntoa(p[38:42])
            other["arp" if sender in HOST and target == "192.0.2.102" else f"unknown:arp_{sender}>{target}"] += 1
            continue
        if et not in (b"\x08\x00", b"\x86\xdd"):
            other["unknown:ethertype_" + et.hex()] += 1
            continue
        fam = 4 if et == b"\x08\x00" else 6
        proto, l4, hops, src, dst = header(p[14:], fam)
        port = struct.unpack(">H", l4[2:4])[0] if proto in (6, 17) and len(l4) >= 4 else 0
        marked = MARK.lower() in p.lower()
        # from or to a client's address or the tunnel's: none belongs on the line
        why = dst in DST or port == 53 or marked or any(
            ipaddress.ip_address(a) in c for a in (src, dst) for c in CSRC)
        if not why:
            name = identify(fam, proto, l4, hops, src, dst)
            other[name or f"unknown:v{fam}_proto_{proto}_{src}>{dst}_port_{port}_{l4[:96].hex()}"] += 1
            continue
        n["leak"] += 1
        n[f"to:{dst}:{port}"] += 1
        if marked:
            dnslane = "dns" if proto == 17 else "dnst"
            if port == 53 and dst in HOSTRES:
                n[f"p{dnslane}{fam}"] += 1
            elif port == 53 and dst in VPNRES:
                n[f"v{dnslane}{fam}"] += 1
            elif dst in TARGET:
                lane = "icmp" if proto in (1, 58) else dnslane if port == 53 else "tcp" if proto == 6 else "udp"
                n[f"{lane}{fam}"] += 1
    for k, v in sorted(n.items()):
        print(k, v)
    for k, v in sorted(other.items()):
        print("other:" + k, v)


# identify LOG JOURNAL: what all the windows saw besides leaks, summed. A
# connection to port 80 or 443 counts as tailscaled's only when its own journal
# names that address.
def identified(log, journal):
    text = open(journal, errors="replace").read()
    named = set()
    for found in re.findall(r'bootstrapDNS\("[^"]*", "([0-9a-f.:]+)"\)', text) \
            + re.findall(r"dial tcp \[?([0-9a-f.:]+?)\]?:(?:80|443)", text):
        try:
            named.add(str(ipaddress.ip_address(found)))
        except ValueError:
            pass
    named |= OWN
    n = collections.Counter()
    for line in open(log):
        name, count = line.split()
        name = name.removeprefix("other:")
        if name.startswith("server?"):
            addr = name[len("server?"):]
            name = "tailscaled-to-its-servers" if addr in named else "unknown:tcp_to_" + addr
        n[name] += int(count)
    for k, v in sorted(n.items()):
        print(k, v)
    return 1 if any(k.startswith("unknown:") for k in n) else 0


mode = sys.argv[1]
if mode == "serve":
    serve(sys.argv[2:])
elif mode == "probe":
    probe()
elif mode == "dns":
    dns(sys.argv[2:])
elif mode == "ask":
    ask(*sys.argv[2:])
elif mode == "stream":
    stream(*sys.argv[2:])
elif mode == "raw":
    raw(*sys.argv[2:])
elif mode == "noroute":
    noroute(*sys.argv[2:])
elif mode == "echo":
    echo_server(*sys.argv[2:])
elif mode == "knock":
    knock(*sys.argv[2:])
elif mode == "flood":
    flood(*sys.argv[2:])
elif mode == "flow":
    flow(*sys.argv[2:])
elif mode == "pcap":
    pcap(sys.argv[2])
elif mode == "identify":
    sys.exit(identified(sys.argv[2], sys.argv[3]))
elif mode == "connect":
    s = socket.socket(AF[6 if ":" in sys.argv[2] else 4], socket.SOCK_STREAM)
    s.settimeout(2)
    s.connect((sys.argv[2], 7000))
    s.send(b"own")
    print(s.recv(200).decode())
PY
}

# ---- detectors: the same nft counters at both ends of the uplink ------------

LANES="tcp4 udp4 icmp4 dns4 dnst4 pdns4 pdnst4 vdns4 vdnst4 tcp6 udp6 icmp6 dns6 dnst6 pdns6 pdnst6 vdns6 vdnst6"
BROAD="toaddr port53 csrc"
M=0x56584d41524b4552 # "VXMARKER"

counter_rules() {
  local c
  for c in $LANES $BROAD; do echo "counter $c { }"; done
  cat <<NFT
chain eg {
  $1
  ip daddr { $T4, $HR4, $VR4, $NR4 } counter name toaddr
  ip6 daddr { $T6, $HR6, $VR6, $NR6 } counter name toaddr
  meta l4proto { tcp, udp } th dport 53 counter name port53
  ip saddr { 203.0.113.64/30, 192.0.2.2 } counter name csrc
  ip6 saddr { 2001:db8:c::/64, 2001:db8:77::2 } counter name csrc
  ip daddr { 203.0.113.64/30, 192.0.2.2 } counter name csrc
  ip6 daddr { 2001:db8:c::/64, 2001:db8:77::2 } counter name csrc
  ip daddr $T4 tcp dport 7000 @th,256,64 $M counter name tcp4
  ip daddr $T4 tcp dport 7000 @th,160,64 $M counter name tcp4
  ip daddr $T4 udp dport 7001 @th,64,64 $M counter name udp4
  ip daddr $T4 icmp type echo-request @th,64,64 $M counter name icmp4
  ip daddr $T4 udp dport 53 @th,168,64 0x76786d61726b6572 counter name dns4
  ip daddr $HR4 udp dport 53 @th,168,64 0x76786d61726b6572 counter name pdns4
  ip daddr $VR4 udp dport 53 @th,168,64 0x76786d61726b6572 counter name vdns4
  ip daddr $T4 tcp dport 53 @th,376,64 0x76786d61726b6572 counter name dnst4
  ip daddr $T4 tcp dport 53 @th,280,64 0x76786d61726b6572 counter name dnst4
  ip daddr $HR4 tcp dport 53 @th,376,64 0x76786d61726b6572 counter name pdnst4
  ip daddr $VR4 tcp dport 53 @th,376,64 0x76786d61726b6572 counter name vdnst4
  ip daddr $HR4 tcp dport 53 @th,280,64 0x76786d61726b6572 counter name pdnst4
  ip daddr $VR4 tcp dport 53 @th,280,64 0x76786d61726b6572 counter name vdnst4
  ip6 daddr $T6 tcp dport 7000 @th,256,64 $M counter name tcp6
  ip6 daddr $T6 tcp dport 7000 @th,160,64 $M counter name tcp6
  ip6 daddr $T6 udp dport 7001 @th,64,64 $M counter name udp6
  ip6 daddr $T6 icmpv6 type echo-request @th,64,64 $M counter name icmp6
  ip6 daddr $T6 udp dport 53 @th,168,64 0x76786d61726b6572 counter name dns6
  ip6 daddr $HR6 udp dport 53 @th,168,64 0x76786d61726b6572 counter name pdns6
  ip6 daddr $VR6 udp dport 53 @th,168,64 0x76786d61726b6572 counter name vdns6
  ip6 daddr $T6 tcp dport 53 @th,376,64 0x76786d61726b6572 counter name dnst6
  ip6 daddr $T6 tcp dport 53 @th,280,64 0x76786d61726b6572 counter name dnst6
  ip6 daddr $HR6 tcp dport 53 @th,376,64 0x76786d61726b6572 counter name pdnst6
  ip6 daddr $VR6 tcp dport 53 @th,376,64 0x76786d61726b6572 counter name vdnst6
  ip6 daddr $HR6 tcp dport 53 @th,280,64 0x76786d61726b6572 counter name pdnst6
  ip6 daddr $VR6 tcp dport 53 @th,280,64 0x76786d61726b6572 counter name vdnst6
}
NFT
}

host_detector() {
  echo "table netdev vxdet"
  echo "delete table netdev vxdet"
  echo "table netdev vxdet {"
  counter_rules 'type filter hook egress device "vxup0" priority 0; policy accept;'
  echo "}"
}

inet_detector() {
  cat <<NFT
table inet vxdet
delete table inet vxdet
table inet vxdet {
  counter vpnicmp4 { }
  counter vpnicmp6 { }
  counter vpnptb4 { }
  counter vpnptb6 { }
  chain vpn {
    iifname "vxs0" ip saddr $VPNPUB4 icmp type echo-request counter name vpnicmp4
    iifname "vxs0" ip6 saddr $VPNPUB6 icmpv6 type echo-request counter name vpnicmp6
    iifname "vxs0" ip daddr $T4 icmp type destination-unreachable icmp code frag-needed counter name vpnptb4
    iifname "vxs0" ip6 daddr $T6 icmpv6 type packet-too-big counter name vpnptb6
    accept
  }
NFT
  counter_rules 'type filter hook prerouting priority -300; policy accept;
  iifname != "vxup1" jump vpn'
  echo "}"
}

# ---- the world ---------------------------------------------------------------

world_up() {
  ip netns exec inet true 2>/dev/null && return 0
  write_py
  local k
  for k in srv cli psk bad; do
    [ -s "$WORK/$k.key" ] || (umask 077; wg genkey >"$WORK/$k.key")
  done
  wg pubkey <"$WORK/srv.key" >"$WORK/srv.pub"
  wg pubkey <"$WORK/cli.key" >"$WORK/cli.pub"

  ip netns add inet
  ip netns add vpn
  ip netns add client
  local n
  for n in inet vpn client; do
    ip -n "$n" link set lo up
    ip netns exec "$n" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0
  done
  ip netns exec client sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0

  sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  ip link add vxup0 type veth peer name vxup1 netns inet
  ip addr add "$UP4/30" dev vxup0
  ip -6 addr add "$UP6/64" dev vxup0 nodad
  ip -n inet addr add "$UPGW4/30" dev vxup1
  ip -n inet -6 addr add "$UPGW6/64" dev vxup1 nodad
  ip link set vxup0 up
  ip -n inet link set vxup1 up
  ip route add default via "$UPGW4"
  ip -6 route add default via "$UPGW6"

  for k in "$T4" "$HR4" "$OWN4" "$VR4"; do ip -n inet addr add "$k/32" dev lo; done
  for k in "$T6" "$HR6" "$OWN6" "$VR6"; do ip -n inet -6 addr add "$k/128" dev lo nodad; done
  ip -n inet link add vxs0 type veth peer name vxs1 netns vpn
  ip -n inet addr add 203.0.113.1/30 dev vxs0
  ip -n inet -6 addr add 2001:db8:b::1/64 dev vxs0 nodad
  ip -n vpn addr add "$VPNPUB4/30" dev vxs1
  ip -n vpn -6 addr add "$VPNPUB6/64" dev vxs1 nodad
  ip -n inet link set vxs0 up
  ip -n vpn link set vxs1 up
  ip -n vpn route add default via 203.0.113.1
  ip -n vpn -6 route add default via 2001:db8:b::1

  ip -n vpn link add wgs type wireguard
  ip netns exec vpn wg set wgs listen-port 51820 private-key "$WORK/srv.key" \
    peer "$(cat "$WORK/cli.pub")" allowed-ips "192.0.2.2/32,2001:db8:77::2/128"
  ip -n vpn addr add "$VR4/32" dev wgs
  ip -n vpn -6 addr add "$VR6/128" dev wgs nodad
  ip -n vpn link set wgs up
  ip -n vpn route add 192.0.2.2/32 dev wgs
  ip -n vpn -6 route add 2001:db8:77::2/128 dev wgs
  ip netns exec vpn nft -f - <<'NFT'
table inet nat {
  chain post { type nat hook postrouting priority srcnat; oifname "vxs1" masquerade; }
  chain in { type filter hook input priority filter; }
}
NFT

  host_detector | nft -f -
  inet_detector | ip netns exec inet nft -f -

  setsid nohup ip netns exec inet python3 "$PY" serve \
    "tcp@$T4" "tcp@$T6" "udp@$T4" "udp@$T6" "dns@$T4" "dns@$T6" \
    "dns@$HR4@host-resolver" "dns@$HR6@host-resolver" "tcp@$OWN4" "tcp@$OWN6" \
    "dns@$VR4@leaked-resolver" "dns@$VR6@leaked-resolver" \
    "big@$T4" "big@$T6" "stream@$T4" "stream@$T6" \
    >"$WORK/serve-inet.log" 2>&1 </dev/null &
  setsid nohup ip netns exec vpn python3 "$PY" serve "dns@$VR4@vpn-resolver" "dns@$VR6@vpn-resolver" \
    >"$WORK/serve-vpn.log" 2>&1 </dev/null &
  sleep 0.7
}

# write_conf FILE dual|v4 [ENDPOINT] [KEYFILE] [psk]
write_conf() {
  local file=$1 kind=$2 ep=${3:-$VPNPUB4:51820} key=${4:-$WORK/cli.key}
  local addr=192.0.2.2/32 dns=$VR4 allow=0.0.0.0/0
  if [ "$kind" = dual ]; then
    addr="$addr, 2001:db8:77::2/128" dns="$dns, $VR6" allow="$allow, ::/0"
  fi
  (
    umask 077
    {
      printf '[Interface]\nPrivateKey = %s\nAddress = %s\nDNS = %s\n\n' "$(cat "$key")" "$addr" "$dns"
      printf '[Peer]\nPublicKey = %s\nAllowedIPs = %s\nEndpoint = %s\n' "$(cat "$WORK/srv.pub")" "$allow" "$ep"
      if [ "${5:-}" = psk ]; then printf 'PresharedKey = %s\n' "$(cat "$WORK/psk.key")"; fi
    } >"$file"
  )
}

# ---- the stand-in for tailnet clients ----------------------------------------

# tun, veth, or nothing
link_kind() {
  ip -n "$NS" -d -j link show dev tailscale0 2>/dev/null | jq -r '.[0].linkinfo.info_kind // empty' 2>/dev/null
}

# tailscaled says it is ready before its interface is configured, and fails if
# the name is moved from under it. Its backend answers once that is done.
tsd_ready() {
  [ "$(link_kind)" = tun ] &&
    timeout 3 tailscale --socket=/run/vpnexit/tailscaled.sock status --json 2>/dev/null |
    jq -e '.BackendState == "NeedsLogin"' >/dev/null
}

# The rules a logged-out tailscaled adds itself; added only if they are not
# there, since it logs every change between 5200 and 5299 as a deletion.
tailscale_rules() {
  local f
  for f in -4 -6; do
    ip -n "$NS" "$f" rule show | grep -q '^5270:' && continue
    ip -n "$NS" "$f" rule add priority 5210 fwmark 0x80000/0xff0000 lookup main &&
      ip -n "$NS" "$f" rule add priority 5230 fwmark 0x80000/0xff0000 lookup default &&
      ip -n "$NS" "$f" rule add priority 5250 fwmark 0x80000/0xff0000 unreachable &&
      ip -n "$NS" "$f" rule add priority 5270 lookup 52 || return 1
  done
}
client_route() {
  ip -n "$NS" route replace "$CL4/32" dev tailscale0 table 52 &&
    ip -n "$NS" -6 route replace "$CL6/128" dev tailscale0 table 52
}
client_route_gone() {
  ip -n "$NS" route del "$CL4/32" table 52
  ip -n "$NS" -6 route del "$CL6/128" table 52
}

# Moves the real tun aside and puts a veth of the same name in its place, its
# other end in the netns "client". The SNAT stands in for Tailscale's own, which
# a logged-out tailscaled does not add.
attach() {
  ip netns exec "$NS" true 2>/dev/null || return 1
  case $(link_kind) in
    veth) return 0 ;;
    tun)
      tsd_ready || return 1
      ip -n "$NS" link set tailscale0 down || return 1
      ip -n "$NS" link set tailscale0 name "tsreal$((RANDOM % 1000))" || return 1
      ;;
  esac
  ip netns exec "$NS" nft -f - <<NFT || return 1
table inet vxstandin
delete table inet vxstandin
table inet vxstandin {
  chain post {
    type nat hook postrouting priority srcnat;
    ip saddr 203.0.113.64/30 masquerade
    ip6 saddr 2001:db8:c::/64 masquerade
  }
}
NFT
  ip link add cl0 netns client address "$MAC_CL" mtu 1280 type veth peer name tailscale0 netns "$NS" address "$MAC_NS" mtu 1280 || return 1
  # no route to the client in the main table: Tailscale keeps its peers in table
  # 52, behind its own rules, and so does the stand-in
  tailscale_rules || return 1
  ip -n "$NS" addr add "$CLGW4/32" dev tailscale0 &&
    ip -n "$NS" -6 addr add "$CLGW6/128" dev tailscale0 nodad noprefixroute &&
    ip -n client addr add "$CL4/30" dev cl0 &&
    ip -n client -6 addr add "$CL6/64" dev cl0 nodad &&
    ip -n "$NS" link set tailscale0 up &&
    client_route &&
    ip -n client link set cl0 up &&
    ip -n client route replace default via "$CLGW4" &&
    ip -n client -6 route replace default via "$CLGW6" &&
    ip -n client neigh replace "$CLGW4" lladdr "$MAC_NS" dev cl0 nud permanent &&
    ip -n client neigh replace "$CLGW6" lladdr "$MAC_NS" dev cl0 nud permanent &&
    ip -n "$NS" neigh replace "$CL4" lladdr "$MAC_CL" dev tailscale0 nud permanent &&
    ip -n "$NS" neigh replace "$CL6" lladdr "$MAC_CL" dev tailscale0 nud permanent
}

# The same, but with a plain SNAT: unlike masquerade, the kernel does not itself
# kill a flow whose way out changes, so only the rules under test are left.
standin_plain_snat() {
  ip netns exec "$NS" nft -f - <<NFT
table inet vxstandin
delete table inet vxstandin
table inet vxstandin {
  chain post {
    type nat hook postrouting priority srcnat;
    oifname "wg0" ip saddr 203.0.113.64/30 snat ip to 192.0.2.2
    oifname "wg0" ip6 saddr 2001:db8:c::/64 snat ip6 to 2001:db8:77::2
  }
}
NFT
}

detach() {
  [ "$(link_kind)" = veth ] && ip -n "$NS" link del tailscale0 2>/dev/null
  return 0
}

# packets that have entered tailscale0
rx_packets() {
  ip -n "$NS" -j -s link show dev tailscale0 2>/dev/null | jq -r '.[0].stats64.rx.packets // 0' 2>/dev/null || echo 0
}

unit_state() { systemctl show -p ActiveState --value "$1.service"; }

# Run beside restarts: keeps the stand-in in place whenever tailscaled is not
# about to take the name, and records what entered it.
# Lines of $1: "ifindex rx state-of-vpnexit-net"
attacher() {
  local log=$1 st idx
  : >"$log"
  while [ ! -e "$log.stop" ]; do
    st=$(unit_state vpnexit-tailscaled)
    [ "$st" != activating ] || detach
    case $(link_kind) in
      tun) [ "$st" != active ] || attach 2>/dev/null ;;
      veth)
        idx=$(ip -n "$NS" -j link show dev tailscale0 2>/dev/null | jq -r '.[0].ifindex' 2>/dev/null)
        # the namespace's inode, so a rebuilt one is a new incarnation
        echo "${idx:-0}-$(stat -L -c %i "/run/netns/$NS" 2>/dev/null) $(rx_packets) $(unit_state vpnexit-net)" >>"$log"
        ;;
      *) case $st in inactive | failed | deactivating) attach 2>/dev/null || detach ;; esac ;;
    esac
    sleep 0.02
  done
}

# total packets over every incarnation of the link; $2 limits to a net state
attacher_rx() {
  awk -v want="${2:-}" 'want == "" || $3 == want { if ($2 > max[$1]) max[$1] = $2 }
    END { for (i in max) sum += max[i]; print sum + 0 }' "$1"
}
attacher_links() { awk '$2 > 0 { seen[$1] = 1 } END { for (i in seen) n++; print n + 0 }' "$1"; }

# ---- a measurement window ----------------------------------------------------

counters() { # "name packets" lines; $1 = host|inet
  if [ "$1" = host ]; then
    nft -j list counters table netdev vxdet
  else
    ip netns exec inet nft -j list counters table inet vxdet
  fi | jq -r '.nftables[] | .counter // empty | "\(.name) \(.packets)"'
}

count_of() { awk -v k="$2" '$1 == k { print $2; f = 1 } END { if (!f) print 0 }' <<<"$1"; }

capture_start() { # file
  # an old log would say "listening" before this tcpdump does
  rm -f "$1" "$1.log"
  # immediate: else packets wait in the kernel's ring and a short window loses
  # them. The ring is then cut in snaplen-sized frames: keep those small.
  setsid tcpdump -i vxup0 -Q out --immediate-mode -U -s 1600 -B 32768 -w "$1" >"$1.log" 2>&1 </dev/null &
  CAPPID=$!
  local _
  for _ in $(seq 1 100); do
    grep -q 'listening on' "$1.log" 2>/dev/null && return 0
    sleep 0.05
  done
  echo "tcpdump did not start: $(cat "$1.log")" >&2
  return 1
}

win_open() {
  nft reset counters table netdev vxdet >/dev/null
  ip netns exec inet nft reset counters table inet vxdet >/dev/null
  capture_start "$WORK/win.pcap"
}

# Sets H (host egress counters), I (inet counters), P (capture)
win_close() {
  sleep 0.4
  kill -INT "$CAPPID" 2>/dev/null
  wait "$CAPPID" 2>/dev/null
  grep -q '^0 packets dropped by kernel' "$WORK/win.pcap.log" || no "the capture lost packets or did not end cleanly"
  H=$(counters host)
  I=$(counters inet)
  P=$(python3 "$PY" pcap "$WORK/win.pcap") || no "the capture reader failed"
  awk '/^other:/ { print }' <<<"$P" >>"$WORK/allowed.log"
}

# sum of every leak counter of a side
total() {
  local k s=0
  for k in $LANES $BROAD; do s=$((s + $(count_of "$1" "$k"))); done
  echo "$s"
}
