"""DHCPAudit — DHCP servers on the segment and what they hand out: more than one server (rogue DHCP), WPAD URL (option
252), DNS / router / WINS / NetBIOS node type, PXE boot (options 66 / 67), domain and search list. One DHCPDISCOVER with a
random MAC (never followed by a REQUEST, so no lease is taken), DHCPINFORM to known servers, and passive listening."""
from __future__ import annotations

import asyncio
import ipaddress
import os
import select
import socket
import struct
import time

from . import __version__
from . import _core as core

MAGIC = b"\x63\x82\x53\x63"
TYPES = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM"}
NODE_TYPES = {1: "B-node (broadcast)", 2: "P-node (WINS only)", 4: "M-node", 8: "H-node"}
PARAMS = bytes([1, 3, 6, 15, 28, 42, 44, 46, 43, 51, 54, 66, 67, 119, 121, 150, 252])
PUBLIC_DNS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "208.67.222.222", "208.67.220.220"}


def build(msg_type: int, mac: bytes, xid: bytes, ciaddr: str = "0.0.0.0", broadcast: bool = True) -> bytes:
    hdr = struct.pack(">BBBB", 1, 1, 6, 0) + xid + struct.pack(">HH", 0, 0x8000 if broadcast else 0)
    hdr += socket.inet_aton(ciaddr) + b"\x00" * 12 + mac + b"\x00" * 10 + b"\x00" * 192
    opts = bytes([53, 1, msg_type]) + bytes([61, 7, 1]) + mac + bytes([55, len(PARAMS)]) + PARAMS
    opts += bytes([60, 8]) + b"MSFT 5.0" + bytes([255])
    return hdr + MAGIC + opts


def parse_options(data: bytes) -> dict:
    out, p = {}, 0
    while p < len(data):
        code = data[p]
        if code == 255:
            break
        if code == 0:
            p += 1
            continue
        if p + 1 >= len(data):
            break
        n = data[p + 1]
        out.setdefault(code, b"")
        out[code] += data[p + 2:p + 2 + n]  # RFC 3396: repeated options concatenate
        p += 2 + n
    return out


def ips(b: bytes) -> list:
    return [socket.inet_ntoa(b[i:i + 4]) for i in range(0, len(b) - 3, 4)]


def search_list(b: bytes) -> list:
    out, p, cur = [], 0, []
    while p < len(b):
        n = b[p]
        if n == 0:
            out.append(".".join(cur))
            cur = []
            p += 1
        elif n & 0xC0 == 0xC0:  # compression pointer: rare in practice, stop here
            break
        else:
            cur.append(b[p + 1:p + 1 + n].decode("latin-1"))
            p += 1 + n
    return [x for x in out if x]


def parse(data: bytes) -> dict | None:
    if len(data) < 240 or data[236:240] != MAGIC:
        return None
    o = parse_options(data[240:])
    t = o.get(53, b"\x00")[0]
    txt = lambda c: o[c].rstrip(b"\x00").decode("latin-1", "replace") if c in o else ""  # noqa: E731
    return {"op": data[0], "type": TYPES.get(t, str(t)), "code": t, "xid": data[4:8].hex(), "yiaddr": socket.inet_ntoa(data[16:20]),
            "siaddr": socket.inet_ntoa(data[20:24]), "giaddr": socket.inet_ntoa(data[24:28]), "chaddr": data[28:34].hex(":"),
            "sname": data[44:108].split(b"\x00")[0].decode("latin-1"), "file": data[108:236].split(b"\x00")[0].decode("latin-1"),
            "server_id": ips(o[54])[0] if 54 in o and len(o[54]) >= 4 else "", "subnet": ips(o[1])[0] if 1 in o and len(o[1]) >= 4 else "",
            "router": ips(o.get(3, b"")), "dns": ips(o.get(6, b"")), "domain": txt(15), "ntp": ips(o.get(42, b"")),
            "wins": ips(o.get(44, b"")), "node_type": o[46][0] if 46 in o and o[46] else None, "lease": struct.unpack(">I", o[51])[0]
            if 51 in o and len(o[51]) == 4 else None, "tftp": txt(66), "bootfile": txt(67), "search": search_list(o.get(119, b"")),
            "wpad": txt(252), "vendor_class": txt(60), "hostname": txt(12), "options": sorted(o)}


# --- capture ------------------------------------------------------------------------------------------------------------

def capture(seconds: float, iface: str, discover: bool, inform_to: list, local_ip: str) -> dict:
    res = {"servers": {}, "clients": {}, "errors": [], "mac": ""}
    socks = []
    try:
        s68 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s68.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s68.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        if iface and hasattr(socket, "SO_BINDTODEVICE"):
            s68.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
        s68.bind(("", 68))
        socks.append(s68)
    except OSError as e:
        res["errors"].append("UDP 68: %s" % e)
        s68 = None
    try:
        s67 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s67.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if iface and hasattr(socket, "SO_BINDTODEVICE"):
            s67.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
        s67.bind(("", 67))
        socks.append(s67)
    except OSError as e:
        core.debug("UDP 67 (passive client view): %s" % e)
    mac = bytes([0x02]) + os.urandom(5)  # locally administered random MAC: no real NIC is named
    res["mac"] = mac.hex(":")
    xids = set()
    if s68:
        if discover:
            xid = os.urandom(4)
            xids.add(xid.hex())
            try:
                s68.sendto(build(1, mac, xid), ("255.255.255.255", 67))
            except OSError as e:
                res["errors"].append("DISCOVER: %s" % e)
        for server in inform_to:
            xid = os.urandom(4)
            xids.add(xid.hex())
            try:
                s68.sendto(build(8, mac, xid, local_ip or "0.0.0.0", broadcast=False), (server, 67))
            except OSError as e:
                core.debug("INFORM to %s: %s" % (server, e))
    end = time.monotonic() + seconds
    try:
        while socks and time.monotonic() < end:
            ready, _, _ = select.select(socks, [], [], min(1.0, max(0.0, end - time.monotonic())))
            for s in ready:
                try:
                    data, addr = s.recvfrom(4096)
                except OSError:
                    continue
                m = parse(data)
                if not m:
                    continue
                if m["op"] == 2 and m["code"] in (2, 5, 6):
                    sid = m["server_id"] or addr[0]
                    e = res["servers"].setdefault(sid, dict(m, source=addr[0], answers=0, mine=False, relay=m["giaddr"] != "0.0.0.0"))
                    e["answers"] += 1
                    if m["xid"] in xids:
                        e["mine"] = True
                        for k, v in m.items():  # our own exchange has the full option set
                            if v not in ("", None, []):
                                e[k] = v
                elif m["op"] == 1 and m["xid"] not in xids:
                    c = res["clients"].setdefault(m["chaddr"], {"hostname": m["hostname"], "vendor": m["vendor_class"], "types": {}})
                    c["types"][m["type"]] = c["types"].get(m["type"], 0) + 1
                    c["hostname"] = c["hostname"] or m["hostname"]
    finally:
        for s in socks:
            s.close()
    return res


def local_address(target: str = "10.255.255.255") -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((target, 67))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return ""


# --- findings -----------------------------------------------------------------------------------------------------------

def analyze(res: dict, expected: list) -> tuple[list, list]:
    rows, findings = [], []
    for sid, e in sorted(res["servers"].items()):
        rows.append({"kind": "server", "host": sid, "offer": e["yiaddr"] if e["yiaddr"] != "0.0.0.0" else "", "router": ", ".join(e["router"]),
                     "dns": ", ".join(e["dns"]), "domain": e["domain"], "wpad": e["wpad"],
                     "extra": "; ".join(x for x in (
                         "relay %s" % e["giaddr"] if e["relay"] else "",
                         "WINS %s" % ", ".join(e["wins"]) if e["wins"] else "",
                         "node %s" % NODE_TYPES.get(e["node_type"], e["node_type"]) if e["node_type"] else "",
                         "PXE %s %s" % (e["tftp"] or e["siaddr"], e["bootfile"]) if e["bootfile"] or e["tftp"] else "") if x)})
    for mac, c in sorted(res["clients"].items()):
        rows.append({"kind": "client", "host": mac, "offer": "", "router": "", "dns": "", "domain": c["hostname"], "wpad": "",
                     "extra": "%s %s" % (c["vendor"], ", ".join("%s x%d" % kv for kv in c["types"].items()))})
    servers = res["servers"]
    unexpected = [s for s in servers if expected and s not in expected]
    if len(servers) > 1 or unexpected:
        findings.append(core.Finding(sorted(servers)[0], 67, "dhcp-multiple-servers",
                                     ("Unexpected DHCP server(s): %s" % ", ".join(unexpected)) if unexpected else
                                     "%d DHCP servers answer on the segment" % len(servers), "medium" if not unexpected else "high",
                                     "DHCP answers came from %s%s. A second server is either a failover partner or a rogue one; a "
                                     "rogue server sets the gateway, DNS and WPAD of every client that boots." % (
                                         ", ".join(sorted(servers)), "" if not expected else " (expected: %s)" % ", ".join(expected)),
                                     {"servers": {s: {k: servers[s][k] for k in ("router", "dns", "domain", "source")} for s in servers}},
                                     "Confirm each server; enable DHCP snooping on the access switches so only trusted ports can answer."))
    for sid, e in servers.items():
        if e["wpad"]:
            findings.append(core.Finding(sid, 67, "dhcp-wpad", "DHCP hands out a WPAD URL: %s" % e["wpad"], "low" if e["wpad"].startswith("http://") else "info",
                                         "Option 252 points clients at %s; clients with 'Automatically detect settings' take their proxy "
                                         "from it. Over HTTP the PAC file can be replaced by anyone who intercepts the request." % e["wpad"],
                                         {"wpad": e["wpad"]}, "Make sure the PAC URL is intended; prefer a proxy set by policy."))
        if e["bootfile"] or e["tftp"]:
            findings.append(core.Finding(sid, 67, "dhcp-pxe", "PXE boot offered (%s)" % (e["bootfile"] or e["tftp"]), "info",
                                         "Options 66 / 67 offer network boot from %s, file %s. PXE / WDS / SCCM boot media often contain "
                                         "network access account credentials or allow unattended images to be read (TFTP)." % (
                                             e["tftp"] or e["siaddr"], e["bootfile"]), {"tftp": e["tftp"] or e["siaddr"], "file": e["bootfile"]},
                                         "Protect PXE with a password, restrict it to build VLANs, and audit the boot images (see SCCMAudit)."))
        if e["node_type"] in (1, 8) or (e["wins"] and e["node_type"] != 2):
            findings.append(core.Finding(sid, 67, "dhcp-netbios-broadcast", "DHCP leaves NetBIOS broadcast resolution on (%s)" % (
                NODE_TYPES.get(e["node_type"], "no node type")), "low",
                "Clients resolve NetBIOS names by broadcast (B- / H-node), which anyone on the segment can answer.",
                {"node_type": e["node_type"], "wins": e["wins"]},
                "Disable NetBIOS over TCP/IP with the Microsoft vendor option 001 (value 2) or set node type P-node (option 46 = 2)."))
        pub = [d for d in e["dns"] if d in PUBLIC_DNS]
        if pub:
            findings.append(core.Finding(sid, 67, "dhcp-public-dns", "DHCP hands out public DNS servers (%s)" % ", ".join(pub), "info",
                                         "Clients resolve names through %s, outside the internal DNS and its logging / filtering." % ", ".join(pub),
                                         {"dns": e["dns"]}, "Hand out the internal resolvers."))
    clients = [c for c in res["clients"].values() if "MSFT" in c["vendor"]]
    if clients:
        findings.append(core.Finding(sorted(servers)[0] if servers else "segment", 68, "dhcp-clients-seen", "%d DHCP client(s) seen (%d Windows)"
                                     % (len(res["clients"]), len(clients)), "info",
                                     "Client broadcasts observed: %s." % ", ".join((c["hostname"] or mac) for mac, c in list(res["clients"].items())[:15]),
                                     {"clients": list(res["clients"])[:200]}, "No action needed; shown for context."))
    return rows, findings


async def run(args) -> int:
    targets = core.build_targets(args, services=("dhcp", "dhcps", "bootps"), ports=(67,))
    servers = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("dhcpaudit", __version__, targets=len(servers))
    discover = not args.no_discover
    local = args.local_ip or (local_address(servers[0]) if servers else "")
    core.info("dhcpaudit: %s%s, listening %ds%s" % ("broadcast DISCOVER (random MAC, no REQUEST)" if discover else "passive",
                                                   ", INFORM to %d server(s)" % len(servers) if servers else "", args.listen,
                                                   " on " + args.iface if args.iface else ""), args.quiet)
    res = await asyncio.to_thread(capture, args.listen, args.iface, discover, servers, local)
    for e in res["errors"]:
        core.warn("%s (run as root / administrator and stop the local DHCP client on that port)" % e)
    rows, findings = analyze(res, args.expected)
    report.results, report.findings = rows, findings
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("kind", "KIND"), ("host", "SERVER / MAC"), ("offer", "OFFER"), ("router", "ROUTER"), ("dns", "DNS"), ("domain", "DOMAIN / NAME"),
           ("wpad", "WPAD"), ("extra", "EXTRA")]


def _ip_list(s: str) -> list:
    out = []
    for x in s.split(","):
        x = x.strip()
        if x:
            ipaddress.ip_address(x)
            out.append(x)
    return out


def parser():
    p = core.base_parser("dhcpaudit", "DHCP servers on the segment (rogue / multiple), WPAD (252), DNS, WINS / node type, PXE. One "
                         "DISCOVER with a random MAC, no REQUEST; INFORM to given servers; passive listening.", __version__,
                         epilog="examples:\n  sudo dhcpaudit\n  sudo dhcpaudit --listen 60 --expected 10.0.0.5,10.0.0.6\n"
                                "  sudo dhcpaudit 10.0.0.5 --no-discover          # INFORM only (routed / relayed servers)")
    g = p.add_argument_group("options")
    g.add_argument("--listen", type=int, default=10, metavar="SECONDS", help="how long to collect answers and broadcasts (default 10)")
    g.add_argument("--iface", default="", help="interface name to send / listen on (Linux, root)")
    g.add_argument("--no-discover", action="store_true", help="do not broadcast a DISCOVER (passive + INFORM to the targets only)")
    g.add_argument("--expected", type=_ip_list, default=[], help="known DHCP servers (comma-separated); any other is reported as high")
    g.add_argument("--local-ip", default="", help="this machine's address for INFORM (default: the route to the first target)")
    p.set_defaults(timeout=5.0, no_targets_ok=True)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
