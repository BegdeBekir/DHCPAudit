import socket
import struct

from dhcpaudit import cli

MAC = bytes.fromhex("02aabbccddee")


def opt(code, data):
    return bytes([code, len(data)]) + data


def server_reply(mtype=2, me="10.0.0.5", router="10.0.0.1", dns=("10.0.0.10",), extra=b"", giaddr="0.0.0.0", xid=b"\x01\x02\x03\x04",
                 file=b""):
    hdr = struct.pack(">BBBB", 2, 1, 6, 0) + xid + b"\x00\x00\x80\x00" + b"\x00" * 4 + socket.inet_aton("10.0.0.200")
    hdr += socket.inet_aton(me) + socket.inet_aton(giaddr) + MAC + b"\x00" * 10 + b"\x00" * 64 + file.ljust(128, b"\x00") + cli.MAGIC
    o = opt(53, bytes([mtype])) + opt(54, socket.inet_aton(me)) + opt(3, socket.inet_aton(router))
    o += opt(6, b"".join(socket.inet_aton(d) for d in dns)) + opt(15, b"corp.local") + opt(51, struct.pack(">I", 3600)) + extra
    return hdr + o + b"\xff"


def entry(data, src):
    m = cli.parse(data)
    return dict(m, source=src, answers=1, mine=True, relay=m["giaddr"] != "0.0.0.0")


def test_build_discover_and_inform():
    d = cli.parse(cli.build(1, MAC, b"\x0a\x0b\x0c\x0d"))
    assert d["type"] == "DISCOVER" and d["chaddr"] == "02:aa:bb:cc:dd:ee" and d["vendor_class"] == "MSFT 5.0" and d["op"] == 1
    i = cli.build(8, MAC, b"\x00\x00\x00\x01", "10.0.0.50", broadcast=False)
    assert cli.parse(i)["type"] == "INFORM" and i[12:16] == socket.inet_aton("10.0.0.50") and i[10:12] == b"\x00\x00"


def test_parse_offer_options():
    extra = (opt(252, b"http://wpad.corp.local/wpad.dat\x00") + opt(46, b"\x08") + opt(44, socket.inet_aton("10.0.0.10"))
             + opt(66, b"10.0.0.7") + opt(67, b"boot\\x64\\wdsnbp.com") + opt(119, b"\x04corp\x05local\x00\x02eu\x04corp\x05local\x00"))
    m = cli.parse(server_reply(extra=extra))
    assert m["type"] == "OFFER" and m["server_id"] == "10.0.0.5" and m["router"] == ["10.0.0.1"] and m["dns"] == ["10.0.0.10"]
    assert m["wpad"] == "http://wpad.corp.local/wpad.dat" and m["node_type"] == 8 and m["wins"] == ["10.0.0.10"]
    assert m["tftp"] == "10.0.0.7" and m["bootfile"].endswith("wdsnbp.com") and m["lease"] == 3600
    assert m["search"] == ["corp.local", "eu.corp.local"] and m["yiaddr"] == "10.0.0.200"


def test_parse_rejects_non_dhcp():
    assert cli.parse(b"x" * 300) is None and cli.parse(b"") is None


def test_repeated_options_concatenate():
    assert cli.parse_options(opt(6, b"\x0a\x00\x00\x01") + opt(6, b"\x0a\x00\x00\x02") + b"\x00\xff") == {6: b"\x0a\x00\x00\x01\x0a\x00\x00\x02"}


def res(*servers, clients=None):
    return {"servers": {s["server_id"]: s for s in servers}, "clients": clients or {}, "errors": [], "mac": ""}


def test_single_clean_server():
    rows, findings = cli.analyze(res(entry(server_reply(), "10.0.0.5")), [])
    assert rows[0]["host"] == "10.0.0.5" and rows[0]["offer"] == "10.0.0.200" and findings == []


def test_two_servers_medium_and_unexpected_high():
    a, b = entry(server_reply(), "10.0.0.5"), entry(server_reply(me="10.0.0.66", router="10.0.0.66", dns=("8.8.8.8",)), "10.0.0.66")
    _, findings = cli.analyze(res(a, b), [])
    by = {f.check: f.severity for f in findings}
    assert by["dhcp-multiple-servers"] == "medium" and by["dhcp-public-dns"] == "info"
    _, findings = cli.analyze(res(a, b), ["10.0.0.5"])
    f = [x for x in findings if x.check == "dhcp-multiple-servers"][0]
    assert f.severity == "high" and "10.0.0.66" in f.title
    _, findings = cli.analyze(res(b), ["10.0.0.5"])  # only a rogue answered
    assert [x.severity for x in findings if x.check == "dhcp-multiple-servers"] == ["high"]


def test_wpad_netbios_pxe():
    extra = opt(252, b"http://wpad/wpad.dat") + opt(46, b"\x08") + opt(66, b"10.0.0.7") + opt(67, b"pxeboot.n12")
    rows, findings = cli.analyze(res(entry(server_reply(extra=extra), "10.0.0.5")), [])
    by = {f.check: f.severity for f in findings}
    assert by == {"dhcp-wpad": "low", "dhcp-netbios-broadcast": "low", "dhcp-pxe": "info"}
    assert "node H-node" in rows[0]["extra"] and "PXE 10.0.0.7 pxeboot.n12" in rows[0]["extra"]


def test_p_node_is_fine():
    extra = opt(46, b"\x02") + opt(44, socket.inet_aton("10.0.0.10"))
    _, findings = cli.analyze(res(entry(server_reply(extra=extra), "10.0.0.5")), [])
    assert findings == []


def test_relay_shown():
    rows, _ = cli.analyze(res(entry(server_reply(giaddr="10.9.0.1"), "10.9.0.1")), [])
    assert "relay 10.9.0.1" in rows[0]["extra"]


def test_clients_seen():
    clients = {"aa:bb:cc:dd:ee:01": {"hostname": "WS01", "vendor": "MSFT 5.0", "types": {"DISCOVER": 1}}}
    rows, findings = cli.analyze(res(entry(server_reply(), "10.0.0.5"), clients=clients), [])
    assert rows[-1]["kind"] == "client" and rows[-1]["domain"] == "WS01"
    assert [f.check for f in findings] == ["dhcp-clients-seen"]


def test_parser():
    a = cli.parser().parse_args(["--expected", "10.0.0.5, 10.0.0.6"])
    assert a.expected == ["10.0.0.5", "10.0.0.6"] and a.listen == 10 and a.no_targets_ok is True
