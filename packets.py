"""Work out what a raw packet says: who sent it, who it is for, and what it is."""
import socket
import struct

EVERYONE = "*"  # Stands for broadcast and multicast destinations.

WEB, SERVICES, REMOTE, OTHER = "web", "services", "remote", "other"

PORTS = {
    20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP",
    68: "DHCP", 69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "POP3", 111: "RPC",
    123: "NTP", 137: "NetBIOS", 138: "NetBIOS", 139: "SMB", 143: "IMAP", 161: "SNMP",
    162: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTP", 514: "Syslog",
    546: "DHCPv6", 547: "DHCPv6", 587: "SMTP", 631: "Printing", 636: "LDAPS",
    873: "rsync", 993: "IMAPS", 995: "POP3S", 1433: "SQL Server", 1521: "Oracle DB",
    1900: "SSDP", 2049: "NFS", 3128: "Proxy", 3306: "MySQL", 3389: "RDP",
    5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM",
    5986: "WinRM", 6379: "Redis", 8080: "HTTP", 8443: "HTTPS", 9090: "Cockpit",
    9100: "Printing",
}
GROUPS = {
    WEB: {"HTTP", "HTTPS", "TLS", "QUIC", "Proxy"},
    SERVICES: {"DNS", "mDNS", "LLMNR", "DHCP", "DHCPv6", "ARP", "NTP", "SSDP", "NetBIOS",
               "ICMP", "ICMPv6", "IGMP", "LLDP", "STP"},
    REMOTE: {"SSH", "Telnet", "RDP", "VNC", "FTP", "TFTP", "SMB", "NFS", "rsync",
             "WinRM", "Cockpit"},
}
GROUP_OF = {name: group for group, names in GROUPS.items() for name in names}

IP_PROTOCOLS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP",
                51: "AH", 58: "ICMPv6", 89: "OSPF", 112: "VRRP", 132: "SCTP"}
TCP_FLAGS = ((2, "SYN"), (16, "ACK"), (1, "FIN"), (4, "RST"), (8, "PSH"), (32, "URG"))
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
             28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
DNS_ERRORS = {1: "bad request", 2: "server failure", 3: "no such name", 5: "refused"}
DHCP_TYPES = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK",
              6: "NAK", 7: "Release", 8: "Inform"}
ICMP_TYPES = {0: "Ping reply", 3: "Destination unreachable", 5: "Redirect",
              8: "Ping request", 11: "Time exceeded"}
ICMP6_TYPES = {1: "Destination unreachable", 2: "Packet too big", 3: "Time exceeded",
               128: "Ping request", 129: "Ping reply", 133: "Router solicitation",
               134: "Router advertisement", 135: "Neighbor solicitation",
               136: "Neighbor advertisement", 143: "Multicast listener report"}
HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ",
                b"PATCH ", b"CONNECT ", b"HTTP/1.")
ENCRYPTED = {"HTTPS", "TLS", "QUIC", "SSH", "IMAPS", "POP3S", "LDAPS"}
EXPLAINED = {"DNS", "mDNS", "LLMNR", "DHCP"}    # Their messages have a layer of their own.
MAX_TEXT = 2000                 # How much of a payload to show as text.


class Packet:
    """One decoded packet. src and dst are addresses, or EVERYONE for dst."""

    __slots__ = ("id", "time", "link", "length", "data", "src", "dst", "dst_shown",
                 "src_mac", "dst_mac", "sport", "dport", "proto", "info", "names",
                 "reverse",
                 "is_arp", "layers", "flags", "seq", "window", "size", "arp_request",
                 "arp_target", "dns", "dhcp_server", "clear_login", "dst_local", "vlans",
                 "payload")

    def __init__(self, when, link, length, data, detail=False):
        self.id = 0
        self.time = when
        self.link = link
        self.length = length
        self.data = data
        self.src = self.dst = self.dst_shown = ""
        self.src_mac = self.dst_mac = None
        self.sport = self.dport = None
        self.proto = "Unknown"
        self.info = ""
        self.names = []      # (address or MAC, name) pairs learned from this packet.
        self.reverse = []    # The same, from someone looking up an address.
        self.is_arp = False
        self.layers = [] if detail else None
        # What the checks in findings.py need.
        self.flags = self.seq = self.window = None  # TCP only.
        self.size = 0               # Bytes of TCP data, also when they weren't all stored.
        self.arp_request, self.arp_target = False, None
        self.dns = None             # (number, whether it is an answer, name)
        self.dhcp_server = False
        self.clear_login = None     # The protocol, when a password was sent unencrypted.
        self.dst_local = False      # Filled in by network.py.
        self.vlans = ()             # Outermost first. There is rarely more than one.
        self.payload = ""           # What it carries, in words. Only with detail.
        try:
            _decode_link(self)
        except (IndexError, struct.error, ValueError):
            # Cut short or damaged. Keep whatever was worked out before that.
            self.info = (self.info + " (incomplete packet)").strip()
        if not self.dst_shown:
            self.dst_shown = self.dst

    @property
    def group(self):
        return GROUP_OF.get(self.proto, OTHER)

    @property
    def vlan(self):
        return ", ".join(map(str, self.vlans))

    @property
    def macs(self):
        """The network cards on the packet itself. In src_mac, ARP can claim another one."""
        if self.link == 1 and len(self.data) >= 12:
            return mac_text(self.data[6:12]), mac_text(self.data[:6])
        return self.src_mac, self.dst_mac

    def layer(self, title, *fields):
        if self.layers is not None:
            self.layers.append({"title": title, "fields": [[n, str(v)] for n, v in fields]})


def mac_text(raw):
    return ":".join("%02x" % byte for byte in raw)


def clean(raw):
    """Turn bytes from the network into text that is safe to show."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    return "".join(c if c.isprintable() else "\N{REPLACEMENT CHARACTER}" for c in text)


def readable(raw):
    """Like clean(), but keeps the lines apart."""
    text = raw.decode("utf-8", "replace").replace("\r\n", "\n").replace("\t", " ")
    return "".join(c if c == "\n" or c.isprintable() and c != "\N{REPLACEMENT CHARACTER}"
                   else "\N{MIDDLE DOT}" for c in text)


def _describe_payload(p, data):
    """Say in plain words what a TCP or UDP packet carries, with the text if there is any."""
    if p.layers is None:
        return
    text = readable(data[:MAX_TEXT])
    is_web = data.startswith(HTTP_METHODS)
    # Text formats often have a few other bytes around them, such as a length in front.
    is_text = bool(data) and text.count("\N{MIDDLE DOT}") * 5 <= len(text)
    if is_web and not is_text:  # A picture, for example, but what comes before it is text.
        text, is_text = readable(data[:MAX_TEXT].split(b"\r\n\r\n")[0]), True
    if not data:
        p.payload = "Nothing. It only manages the connection." if p.flags is not None else "Nothing"
    elif p.flags is not None and data[0] in (20, 21, 22) and data[1:2] == b"\x03":
        p.payload, is_text = "Sets up or ends encryption", False
    elif p.proto in ENCRYPTED and not is_web and not data.startswith(b"SSH-"):
        p.payload, is_text = "Encrypted. Only the two ends can read it.", False
    elif p.proto in EXPLAINED:
        p.payload, is_text = p.proto + " message", False
    elif p.clear_login:
        p.payload = "Readable text from a login that isn't encrypted"
    elif is_text:
        line = " ".join(text.replace("\N{MIDDLE DOT}", " ").split())
        p.payload = "Text: " + (line[:100] + "\N{HORIZONTAL ELLIPSIS}" if len(line) > 100 else line)
    else:
        p.payload = "Binary data, not readable as text"
    fields = [("What it is", "Readable text" if p.payload.startswith("Text: ") else p.payload), ("Size", "{} bytes".format(len(data)))]
    if is_text:
        fields.append(("Text", text))
    p.layer("Payload", *fields)


def _need(data, size):
    if len(data) < size:
        raise ValueError("cut short")


def _decode_link(p):
    data = p.data
    if p.link == 1:  # Ethernet
        _need(data, 14)
        p.dst_mac, p.src_mac = mac_text(data[:6]), mac_text(data[6:12])
        p.src = p.src_mac
        p.dst = EVERYONE if data[0] & 1 else p.dst_mac
        p.dst_shown = p.dst_mac
        kind, offset = struct.unpack_from("!H", data, 12)[0], 14
        p.layer("Ethernet", ("From", p.src_mac), ("To", p.dst_mac), ("Type", "0x%04x" % kind))
        _decode_type(p, kind, data[offset:])
    elif p.link in (113, 276):  # Linux "any" captures
        if p.link == 113:
            _need(data, 16)
            size, raw, kind, rest = data[5], data[6:14], data[14:16], data[16:]
        else:
            _need(data, 20)
            size, raw, kind, rest = data[11], data[12:20], data[:2], data[20:]
        kind = struct.unpack("!H", kind)[0]
        if size == 6:
            p.src_mac = p.src = mac_text(raw[:6])
        p.layer("Linux capture", ("From", p.src_mac or "not recorded"),
                ("Type", "0x%04x" % kind))
        _decode_type(p, kind, rest)
    elif p.link in (12, 14, 101, 228, 229):  # No link header, just IP
        _need(data, 1)
        _decode_type(p, 0x86DD if data[0] >> 4 == 6 else 0x0800, data)
    elif p.link in (0, 108):  # BSD and macOS loopback
        _need(data, 5)
        _decode_type(p, 0x86DD if data[4] >> 4 == 6 else 0x0800, data[4:])
    else:
        p.info = "Link type {} isn't supported".format(p.link)


def _decode_type(p, kind, data):
    while kind in (0x8100, 0x88A8):
        tag, kind = struct.unpack_from("!HH", data)
        data = data[4:]
        if tag & 0xFFF:  # 0 means that it only has a priority.
            p.vlans += (tag & 0xFFF,)
        p.layer("VLAN tag", ("VLAN", tag & 0xFFF), ("Priority", tag >> 13))
    if kind == 0x0800:
        _decode_ipv4(p, data)
    elif kind == 0x86DD:
        _decode_ipv6(p, data)
    elif kind == 0x0806:
        _decode_arp(p, data)
    elif kind == 0x88CC:
        p.proto, p.info = "LLDP", "Switch or device announcement"
    elif kind < 0x600 and data[:2] == b"\x42\x42":
        p.proto, p.info = "STP", "Switch loop protection"
    else:
        p.proto = "Ethernet"
        p.info = "Type 0x%04x" % kind if kind >= 0x600 else "{} bytes".format(kind)


def _decode_arp(p, data):
    p.proto, p.is_arp = "ARP", True
    _need(data, 28)
    operation = struct.unpack_from("!H", data, 6)[0]
    sender_mac, sender = mac_text(data[8:14]), socket.inet_ntoa(data[14:18])
    target = socket.inet_ntoa(data[24:28])
    p.arp_request, p.arp_target = operation == 1, target
    if sender != "0.0.0.0":
        p.src, p.src_mac = sender, sender_mac
    if operation == 1:
        p.info = "Who has {}? Tell {}".format(target, sender)
    else:
        p.info = "{} is at {}".format(sender, sender_mac)
        if p.dst != EVERYONE:
            p.dst = p.dst_shown = target
    p.layer("ARP", ("Operation", {1: "Request", 2: "Reply"}.get(operation, operation)),
            ("Sender", "{} ({})".format(sender, sender_mac)), ("Looking for", target))


def _set_addresses(p, src, dst, multicast):
    p.src, p.dst_shown = src, dst
    p.dst = EVERYONE if multicast or p.dst_mac == "ff:ff:ff:ff:ff:ff" else dst


def _decode_ipv4(p, data):
    _need(data, 20)
    size = (data[0] & 15) * 4
    total, ident, fragment = struct.unpack_from("!HHH", data, 2)
    ttl, number = data[8], data[9]
    if data[0] >> 4 != 4 or size < 20:
        raise ValueError("not IPv4")
    _set_addresses(p, socket.inet_ntoa(data[12:16]), socket.inet_ntoa(data[16:20]),
                   224 <= data[16] <= 239 or data[16:20] == b"\xff" * 4)
    p.layer("IPv4", ("From", p.src), ("To", p.dst_shown), ("Time to live", ttl),
            ("Protocol", IP_PROTOCOLS.get(number, number)), ("Length", total),
            ("Identification", ident))
    # A length of 0 means the card splits this packet later, so use what is there.
    payload = data[size:total] if total >= size else data[size:]
    if fragment & 0x1FFF:
        p.proto = IP_PROTOCOLS.get(number, "IP")
        p.info = "Later part of a split packet"
        return
    p.size = max(0, total - size) if total else len(payload)
    _decode_transport(p, number, payload)


def _decode_ipv6(p, data):
    _need(data, 40)
    if data[0] >> 4 != 6:
        raise ValueError("not IPv6")
    total, number, hops = struct.unpack_from("!HBB", data, 4)
    _set_addresses(p, socket.inet_ntop(socket.AF_INET6, data[8:24]),
                   socket.inet_ntop(socket.AF_INET6, data[24:40]), data[24] == 0xFF)
    payload = data[40:40 + total] if total else data[40:]
    split, headers = False, 0
    while number in (0, 43, 44, 60):
        _need(payload, 8)
        if number == 44:
            split = struct.unpack_from("!H", payload, 2)[0] >> 3 != 0
            size = 8
        else:
            size = (payload[1] + 1) * 8
        headers += size
        number, payload = payload[0], payload[size:]
    p.layer("IPv6", ("From", p.src), ("To", p.dst_shown), ("Hop limit", hops),
            ("Protocol", IP_PROTOCOLS.get(number, number)), ("Length", total))
    if split:
        p.proto = IP_PROTOCOLS.get(number, "IP")
        p.info = "Later part of a split packet"
        return
    p.size = max(0, total - headers) if total else len(payload)
    _decode_transport(p, number, payload)


def _decode_transport(p, number, data):
    p.proto = IP_PROTOCOLS.get(number, "IP {}".format(number))
    if number == 6:
        _decode_tcp(p, data)
    elif number == 17:
        _decode_udp(p, data)
    elif number in (1, 58):
        _need(data, 4)
        names = ICMP_TYPES if number == 1 else ICMP6_TYPES
        p.info = names.get(data[0], "Type {}".format(data[0]))
        p.layer(p.proto, ("Message", p.info), ("Type", data[0]), ("Code", data[1]))
    elif number == 2:
        p.info = "Multicast group membership"


def _port_name(p):
    """Name the service. The lower port is nearly always the server's."""
    for port in sorted((p.sport, p.dport)):
        if port in PORTS:
            return PORTS[port]
    return None


def _decode_tcp(p, data):
    _need(data, 20)
    p.sport, p.dport, sequence, ack = struct.unpack_from("!HHII", data)
    size = (data[12] >> 4) * 4
    if size < 20:
        raise ValueError("bad TCP header")
    flags = " ".join(name for bit, name in TCP_FLAGS if data[13] & bit)
    window = struct.unpack_from("!H", data, 14)[0]
    payload = data[size:]
    p.flags, p.seq, p.window = data[13], sequence, window
    p.size = max(0, p.size - size)
    p.proto = _port_name(p) or "TCP"
    p.layer("TCP", ("From port", p.sport), ("To port", p.dport), ("Flags", flags or "none"),
            ("Sequence", sequence), ("Acknowledgment", ack), ("Window", window),
            ("Data", "{} bytes".format(len(payload))))
    if data[13] & 4:
        p.info = "Connection refused or reset"
    elif data[13] & 2:
        p.info = "Connection accepted" if data[13] & 16 else "Opens a connection"
    elif data[13] & 1:
        p.info = "Closes the connection"
    elif payload:
        p.info = "{} bytes of data".format(len(payload))
    else:
        p.info = "Acknowledges data"
    p.info += ", {} \u2192 {}".format(p.sport, p.dport)
    try:
        if payload:
            _decode_tcp_data(p, payload)
    finally:  # Also when that was cut short.
        _describe_payload(p, payload)


def _decode_tcp_data(p, payload):
    if payload[0] == 22 and payload[1:2] == b"\x03":
        _decode_tls(p, payload)
    elif payload.startswith(HTTP_METHODS):
        _decode_http(p, payload)
    elif payload.startswith(b"SSH-"):
        p.proto = "SSH"
        p.info = "Says hello: " + clean(payload[:80].split(b"\r")[0].split(b"\n")[0])
    elif 53 in (p.sport, p.dport) and len(payload) > 2:
        _decode_dns(p, payload[2:])
    elif p.dport == 21 and payload[:5].upper() == b"PASS ":
        p.info, p.clear_login = "Sends a password", "FTP"
    elif p.sport == 23 and b"assword:" in payload:
        p.info, p.clear_login = "Asks for a password", "Telnet"


def _decode_udp(p, data):
    _need(data, 8)
    p.sport, p.dport, length = struct.unpack_from("!HHH", data)
    payload = data[8:]
    p.proto = _port_name(p) or "UDP"
    if p.proto == "HTTPS":
        p.proto = "QUIC"
    p.info = "{} bytes of data, {} \u2192 {}".format(len(payload), p.sport, p.dport)
    p.layer("UDP", ("From port", p.sport), ("To port", p.dport), ("Length", length))
    try:
        if p.proto in ("DNS", "mDNS", "LLMNR"):
            _decode_dns(p, payload)
        elif p.proto == "DHCP":
            _decode_dhcp(p, payload)
    finally:
        _describe_payload(p, payload)


def _decode_tls(p, data):
    if p.proto == "TCP":
        p.proto = "TLS"
    if len(data) < 44 or data[5] != 1:
        if len(data) > 5 and data[5] == 2:
            p.info = "Server answers the secure connection"
        return
    p.info = "Starts a secure connection"
    offset = 43
    offset += 1 + data[offset]                                      # session
    offset += 2 + struct.unpack_from("!H", data, offset)[0]         # ciphers
    offset += 1 + data[offset]                                      # compression
    end = min(len(data), offset + 2 + struct.unpack_from("!H", data, offset)[0])
    offset += 2
    while offset + 4 <= end:
        kind, size = struct.unpack_from("!HH", data, offset)
        if kind == 0 and size > 5:
            length = struct.unpack_from("!H", data, offset + 7)[0]
            name = clean(data[offset + 9:offset + 9 + length])
            p.info = "Starts a secure connection to " + name
            if p.dst != EVERYONE:
                p.names.append((p.dst, name))
            p.layer("TLS", ("Message", "Client hello"), ("Server name", name))
            return
        offset += 4 + size


def _decode_http(p, data):
    if p.proto == "TCP":
        p.proto = "HTTP"
    lines = data[:4096].split(b"\r\n\r\n")[0].split(b"\r\n")
    p.info = clean(lines[0][:200])
    fields = [("First line", p.info)]
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        fields.append((clean(name), clean(value.strip())))
        if name.lower() == b"authorization" and value.strip()[:6].lower() == b"basic ":
            p.clear_login = "HTTP"
        if name.lower() == b"host" and not data.startswith(b"HTTP/"):
            host = clean(value.strip()).split(":")[0]
            if host and p.dst != EVERYONE and not host.replace(".", "").isdigit():
                p.names.append((p.dst, host))
    p.layer("HTTP", *fields)


def _dns_name(data, offset):
    labels, after = [], None
    for _ in range(128):  # Enough for any real name; stops pointer loops.
        size = data[offset]
        if size == 0:
            return ".".join(labels), after or offset + 1
        if size >= 0xC0:
            after = after or offset + 2
            offset = struct.unpack_from("!H", data, offset)[0] & 0x3FFF
        else:
            labels.append(clean(data[offset + 1:offset + 1 + size]))
            offset += 1 + size
    raise ValueError("bad name")


def _looked_up_address(name):
    """Turn 4.3.2.1.in-addr.arpa, or the long ip6.arpa form, back into an address."""
    parts = name.lower().split(".")
    try:
        if parts[-2:] == ["in-addr", "arpa"] and len(parts) == 6:
            return socket.inet_ntoa(bytes(int(part) for part in parts[3::-1]))
        if parts[-2:] == ["ip6", "arpa"] and len(parts) == 34:
            return socket.inet_ntop(socket.AF_INET6, bytes.fromhex("".join(parts[31::-1])))
    except ValueError:
        pass
    return None


def _decode_dns(p, data):
    _need(data, 12)
    number, flags, questions, answers = struct.unpack_from("!HHHH", data)
    reply = flags & 0x8000
    offset, asked, kinds = 12, [], []
    for _ in range(questions):
        name, offset = _dns_name(data, offset)
        kind = struct.unpack_from("!H", data, offset)[0]
        offset += 4
        asked.append(name)
        kinds.append(DNS_TYPES.get(kind, str(kind)))
    if p.proto == "DNS" and asked:
        p.dns = number, bool(reply), asked[0]
    if not reply:
        p.info = "Asks for {} ({})".format(asked[0], kinds[0]) if asked else "Question"
    elif flags & 15:
        p.info = "Answer for {}: {}".format(
            asked[0] if asked else "?", DNS_ERRORS.get(flags & 15, "error"))
    else:
        p.info = "Answer" + (" for " + asked[0] if asked else "")

    found = []
    for _ in range(answers if reply else 0):
        name, offset = _dns_name(data, offset)
        kind, _, _, size = struct.unpack_from("!HHIH", data, offset)
        offset += 10
        _need(data, offset + size)
        value = data[offset:offset + size]
        if kind == 1 and size == 4 or kind == 28 and size == 16:
            family = socket.AF_INET if kind == 1 else socket.AF_INET6
            text = socket.inet_ntop(family, value)
            # Use the name that was asked for, not the alias it led to.
            p.names.append((text, asked[0] if asked else name))
        elif kind in (2, 5, 12):
            text = _dns_name(data, offset)[0]
            address = _looked_up_address(name) if kind == 12 else None
            if address and text:
                p.reverse.append((address, text))
        else:
            text = "{} bytes".format(size)
        found.append((name, "{} {}".format(DNS_TYPES.get(kind, kind), text)))
        offset += size
    if found and not flags & 15:
        p.info += ": " + ", ".join(value.split(" ", 1)[1] for _, value in found[:3])
    p.layer(p.proto, ("Message", "Answer" if reply else "Question"),
            *([("Asked for", "{} ({})".format(n, k)) for n, k in zip(asked, kinds)] + found))


def _decode_dhcp(p, data):
    _need(data, 240)
    client = mac_text(data[28:34])
    given = socket.inet_ntoa(data[16:20])
    kind, name, offset = None, "", 240
    while offset + 1 < len(data) and data[offset] != 255:
        if data[offset] == 0:
            offset += 1
            continue
        code, size = data[offset], data[offset + 1]
        value = data[offset + 2:offset + 2 + size]
        if code == 53 and value:
            kind = value[0]
        elif code == 12:
            name = clean(value)
        offset += 2 + size
    p.info = DHCP_TYPES.get(kind, "Message")
    if data[0] == 2 and given != "0.0.0.0":
        p.info += ": gives {} to {}".format(given, client)
    elif name:
        p.info += " from " + name
    p.dhcp_server = data[0] == 2 and kind in (2, 5)
    if name and data[0] == 1:
        p.names.append((client, name))
    if p.src == "0.0.0.0" and p.src_mac:
        p.src = p.src_mac  # It has no address yet.
    p.layer("DHCP", ("Message", DHCP_TYPES.get(kind, "Unknown")), ("Client", client),
            ("Address given", given), ("Client name", name or "not given"))
