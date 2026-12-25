"""Make up traffic for an invented office network, to try the map without capturing.

Names use the example.* domains, and outside addresses come from the ranges that are
set aside for documentation, so nothing here belongs to a real person or company.
"""
import random
import socket
import struct
import time

ROUTER = ("192.168.10.1", "02:00:5e:00:0a:01")
LAPTOP = ("192.168.10.20", "02:00:5e:00:0a:14")
OWN_ADDRESSES = [LAPTOP[0]]
OWN_NAME = "admin-laptop"
DEVICES = {
    "file-server": ("192.168.10.10", "02:00:5e:00:0a:0a"),
    "web-server": ("192.168.10.11", "02:00:5e:00:0a:0b"),
    "db-server": ("192.168.10.12", "02:00:5e:00:0a:0c"),
    "office-printer": ("192.168.10.30", "02:00:5e:00:0a:1e"),
    "reception-pc": ("192.168.10.41", "02:00:5e:00:0a:29"),
    "meeting-room-tv": ("192.168.10.52", "02:00:5e:00:0a:34"),
}
SITES = {
    "www.example.com": "198.51.100.20", "mail.example.com": "198.51.100.25",
    "updates.example.org": "203.0.113.40", "video.example.net": "203.0.113.77",
    "backup.example.net": "192.0.2.15", "chat.example.org": "198.51.100.88",
}
SYN, SYN_ACK, ACK, DATA = 2, 18, 16, 24


def mac_bytes(text):
    return bytes(int(part, 16) for part in text.split(":"))


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ethernet(src_mac, dst_mac, kind, payload):
    return mac_bytes(dst_mac) + mac_bytes(src_mac) + struct.pack("!H", kind) + payload


def ip(src, dst, number, payload, dst_mac=None):
    """src and dst are (address, MAC) pairs."""
    def header(check):
        return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0x4000, 64, number,
                           check, socket.inet_aton(src[0]), socket.inet_aton(dst[0]))
    return ethernet(src[1], dst_mac or dst[1], 0x0800,
                    header(checksum(header(0))) + payload)


def _with_checksum(src, dst, number, segment, at):
    pseudo = (socket.inet_aton(src[0]) + socket.inet_aton(dst[0])
              + struct.pack("!BBH", 0, number, len(segment)))
    value = checksum(pseudo + segment)
    check = struct.pack("!H", 0xFFFF if number == 17 and not value else value)
    return segment[:at] + check + segment[at + 2:]


def tcp(src, sport, dst, dport, flags=DATA, payload=b"", seq=1, ack=1):
    segment = struct.pack("!HHIIBBHHH", sport, dport, seq, ack if flags & 16 else 0, 0x50,
                          flags, 64240, 0, 0) + payload
    return ip(src, dst, 6, _with_checksum(src, dst, 6, segment, 16))


def udp(src, sport, dst, dport, payload):
    segment = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    return ip(src, dst, 17, _with_checksum(src, dst, 17, segment, 6))


def ping(src, dst, reply=False):
    body = struct.pack("!BBHHH", 0 if reply else 8, 0, 0, 1, 1) + b"network map sample"
    return ip(src, dst, 1, body[:2] + struct.pack("!H", checksum(body)) + body[4:])


def arp(sender, target, reply=False):
    body = (struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2 if reply else 1)
            + mac_bytes(sender[1]) + socket.inet_aton(sender[0])
            + (mac_bytes(target[1]) if reply else bytes(6)) + socket.inet_aton(target[0]))
    return ethernet(sender[1], target[1] if reply else "ff:ff:ff:ff:ff:ff", 0x0806, body)


def dns(name, address=None, number=1):
    question = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    question += b"\0" + struct.pack("!HH", 1, 1)
    header = struct.pack("!HHHHHH", number, 0x8180 if address else 0x0100, 1,
                         1 if address else 0, 0, 0)
    answer = b""
    if address:
        answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 300, 4) + socket.inet_aton(address)
    return header + question + answer


def dhcp_request(device, name):
    options = b"\x63\x82\x53\x63" + bytes([53, 1, 3, 12, len(name)]) + name.encode() + b"\xff"
    return (struct.pack("!BBBBIHH", 1, 1, 6, 0, 7, 0, 0) + socket.inet_aton(device[0])
            + bytes(12) + mac_bytes(device[1]) + bytes(10 + 64 + 128) + options)


def client_hello(name):
    raw = name.encode()
    server = struct.pack("!HBH", len(raw) + 3, 0, len(raw)) + raw
    extensions = struct.pack("!HH", 0, len(server)) + server
    body = (b"\x03\x03" + bytes(32) + b"\0" + struct.pack("!HH", 2, 0x1301) + b"\x01\0"
            + struct.pack("!H", len(extensions)) + extensions)
    hello = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hello)) + hello


def site(name):
    return SITES[name], ROUTER[1]  # Outside traffic goes through the router's card.


def everyone():
    return "192.168.10.255", "ff:ff:ff:ff:ff:ff"


def opening():
    """What each device says when it first joins: its name, and who the router is."""
    for name, device in DEVICES.items():
        yield udp(device, 68, ("255.255.255.255", "ff:ff:ff:ff:ff:ff"), 67,
                  dhcp_request(device, name))
        yield arp(device, ROUTER)
        yield arp(ROUTER, device, reply=True)
    yield arp(LAPTOP, ROUTER)
    yield arp(ROUTER, LAPTOP, reply=True)


def visit(rng, device, name):
    """Look a site up, connect to it and download something."""
    port = rng.randint(40000, 60000)
    there = site(name)
    yield udp(device, port, ROUTER, 53, dns(name))
    yield udp(ROUTER, 53, device, port, dns(name, SITES[name]))
    yield tcp(device, port, there, 443, SYN)
    yield tcp(there, 443, device, port, SYN_ACK)
    yield tcp(device, port, there, 443, ACK)
    yield tcp(device, port, there, 443, DATA, client_hello(name))
    for _ in range(rng.randint(4, 18)):
        yield tcp(there, 443, device, port, DATA,
                  b"\x17\x03\x03" + bytes(rng.randint(300, 1400)))
        if rng.random() < 0.5:
            yield tcp(device, port, there, 443, ACK)


def exchange(rng, client, server, port, rounds, most):
    source = 50000 + port % 1000
    for _ in range(rounds):
        yield tcp(client, source, server, port, DATA, bytes(rng.randint(40, 160)))
        yield tcp(server, port, client, source, DATA, bytes(rng.randint(60, most)))


def activity(rng):
    """One thing that happens on the network, picked at random."""
    d = DEVICES
    choice = rng.random()
    if choice < 0.34:
        who = rng.choice([LAPTOP, d["reception-pc"]])
        return visit(rng, who, rng.choice(["www.example.com", "mail.example.com",
                                           "chat.example.org"]))
    if choice < 0.46:
        return visit(rng, d["meeting-room-tv"], "video.example.net")
    if choice < 0.52:
        return visit(rng, d["web-server"], "updates.example.org")
    if choice < 0.60:
        return visit(rng, d["file-server"], "backup.example.net")
    if choice < 0.72:
        return exchange(rng, LAPTOP, d["web-server"], 22, 6, 400)
    if choice < 0.82:
        return exchange(rng, d["reception-pc"], d["file-server"], 445, 8, 1400)
    if choice < 0.92:
        return exchange(rng, d["web-server"], d["db-server"], 5432, 6, 900)
    if choice < 0.95:
        return exchange(rng, d["reception-pc"], d["office-printer"], 9100, 5, 80)
    if choice < 0.98:
        return iter([ping(LAPTOP, d["db-server"]), ping(d["db-server"], LAPTOP, reply=True)])
    return iter([udp(d["office-printer"], 137, everyone(), 137, bytes(12))])


def traffic(rng=None):
    """Yield (seconds to wait, packet bytes) for ever."""
    rng = rng or random.Random()
    for data in opening():
        yield 0.005, data
    running = []
    while True:
        while len(running) < 4:
            running.append(activity(rng))
        current = rng.choice(running)
        data = next(current, None)
        if data is None:
            running.remove(current)
        else:
            yield rng.expovariate(1 / 0.03), data


def play(add, stopped):
    """Call add(time, link type, bytes) in real time until stopped is set."""
    for wait, data in traffic():
        if stopped.wait(wait):
            return
        add(time.time(), 1, data)
