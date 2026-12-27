import io
import itertools
import json
import os
import random
import socket
import struct
import sys
import threading
import time
import unittest
import unittest.mock
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import capture
import demo
import network_map
import pcapfile
from lookup import Lookup
from network import Network
from packets import EVERYONE, Packet


def packet(data, when=1.0, link=1, detail=False):
    return Packet(when, link, len(data), data, detail)


def sample(number=3000):
    return [data for _, data in itertools.islice(demo.traffic(random.Random(1)), number)]


def filled(frames, own=()):
    network = Network()
    network.reset(own, "me" if own else "")
    for index, data in enumerate(frames):
        network.add(packet(data, when=1000 + index / 100))
    return network


class PacketTests(unittest.TestCase):
    def test_dns_answer_gives_the_address_a_name(self):
        p = packet(demo.udp(demo.ROUTER, 53, demo.LAPTOP, 40000,
                            demo.dns("www.example.com", "198.51.100.20")))
        self.assertEqual((p.proto, p.names), ("DNS", [("198.51.100.20", "www.example.com")]))
        self.assertIn("198.51.100.20", p.info)

    def test_secure_connection_gives_the_server_name(self):
        p = packet(demo.tcp(demo.LAPTOP, 40000, demo.site("mail.example.com"), 443,
                            payload=demo.client_hello("mail.example.com")))
        self.assertEqual(p.proto, "HTTPS")
        self.assertEqual(p.names, [("198.51.100.25", "mail.example.com")])

    def test_dhcp_and_arp(self):
        device = demo.DEVICES["file-server"]
        p = packet(demo.udp(device, 68, demo.everyone(), 67,
                            demo.dhcp_request(device, "file-server")))
        self.assertEqual((p.names, p.dst), ([(device[1], "file-server")], EVERYONE))
        p = packet(demo.arp(demo.LAPTOP, demo.ROUTER))
        self.assertEqual(p.info, "Who has 192.168.10.1? Tell 192.168.10.20")

    def test_ipv6_and_vlan(self):
        udp = struct.pack("!HHHH", 5000, 53, 8, 0)
        ip6 = struct.pack("!IHBB", 6 << 28, 8, 17, 64) + bytes(15) + b"\1" + bytes(15) + b"\2"
        p = packet(ip6 + udp, link=101)
        self.assertEqual((p.src, p.dst, p.dport), ("::1", "::2", 53))
        frame = demo.ping(demo.LAPTOP, demo.ROUTER)
        p = packet(frame[:12] + b"\x81\x00\x00\x05" + frame[12:], detail=True)
        self.assertEqual((p.proto, p.dst), ("ICMP", demo.ROUTER[0]))
        self.assertIn(["VLAN", "5"], p.layers[1]["fields"])

    def test_vlans_in_vlans_and_priority_only(self):
        frame = demo.ping(demo.LAPTOP, demo.ROUTER)
        def tagged(tags):
            return packet(frame[:12] + bytes.fromhex(tags) + frame[12:])
        self.assertEqual(tagged("88a80064 8100600a").vlan, "100, 10")
        self.assertEqual((tagged("8100e000").vlan, tagged("8100e000").proto), ("", "ICMP"))

    def test_payload_in_words(self):
        def carried(payload, port=9999, make=demo.tcp):
            return packet(make(demo.LAPTOP, 40000, demo.ROUTER, port, payload=payload), detail=True)
        def text(p):
            return dict(p.layers[-1]["fields"]).get("Text")
        p = carried(b"hello\r\nworld\0")
        self.assertEqual((p.payload, text(p)), ("Text: hello world", "hello\nworld\u00b7"))
        self.assertEqual(carried(b"x" * 200).payload, "Text: " + "x" * 100 + "\u2026")
        self.assertEqual(carried(b"").payload, "Nothing. It only manages the connection.")
        self.assertEqual(carried(b"", make=demo.udp).payload, "Nothing")
        self.assertEqual(carried(bytes(50)).payload, "Binary data, not readable as text")
        for secret in (carried(b"\x17\x03\x03hello", 443), carried(b"hello", 443, demo.udp),
                       carried(b"hello", 22)):
            self.assertEqual(secret.payload, "Encrypted. Only the two ends can read it.")
            self.assertIsNone(text(secret))
        hello = carried(demo.client_hello("www.example.com"), 443)
        self.assertEqual(hello.payload, "Sets up or ends encryption")
        picture = carried(b"HTTP/1.1 200 OK\r\nA: b\r\n\r\n" + bytes(900), 80)
        self.assertEqual(text(picture), "HTTP/1.1 200 OK\nA: b")
        login = carried(b"PASS secret1\r\n", 21)
        self.assertNotIn("secret1", login.payload)

    def test_payload_is_shown_when_the_message_in_it_is_cut_short(self):
        p = packet(demo.udp(demo.LAPTOP, 40000, demo.ROUTER, 53, b"abc"), detail=True)
        self.assertEqual((p.payload, p.layers[-1]["title"]), ("DNS message", "Payload"))

    def test_address_lookups_are_kept_apart(self):
        def answer(question, name):
            data = demo.dns(question, "192.0.2.1")
            raw = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"
            data = data[:-14] + struct.pack("!HHIH", 12, 1, 300, len(raw)) + raw
            return packet(demo.udp(demo.ROUTER, 53, demo.LAPTOP, 40000, data))
        p = answer("20.100.51.198.in-addr.arpa", "host.example.net")
        self.assertEqual((p.names, p.reverse), ([], [("198.51.100.20", "host.example.net")]))
        p = answer("1." + "0." * 23 + "8.b.d.0.1.0.0.2.ip6.arpa", "six.example.net")
        self.assertEqual(p.reverse, [("2001:db8::1", "six.example.net")])
        self.assertEqual(answer("999.1.1.1.in-addr.arpa", "a.b").reverse, [])

    def test_control_characters_are_not_shown(self):
        p = packet(demo.tcp(demo.LAPTOP, 40000, demo.site("www.example.com"), 80,
                            payload=b"GET /\x1b[31m HTTP/1.1\r\n\r\n"))
        self.assertNotIn("\x1b", p.info)

    def test_damaged_packets_never_raise(self):
        rng = random.Random(2)
        for data in sample(1500):
            broken = bytearray(data[:rng.randint(0, len(data))])
            for _ in range(rng.randint(0, 6)):
                if broken:
                    broken[rng.randrange(len(broken))] = rng.randrange(256)
            for link in (0, 1, 101, 113, 276, 999):
                packet(bytes(broken), link=link, detail=True)


class FileTests(unittest.TestCase):
    packets = [(1700000000.25, 1, 60, b"abc"), (1700000001.5, 101, 5, b"hello")]

    def test_what_is_saved_can_be_opened(self):
        stream = io.BytesIO()
        pcapfile.write(stream, self.packets)
        stream.seek(0)
        self.assertEqual(list(pcapfile.read(stream)), self.packets)

    def test_older_format_in_both_byte_orders(self):
        for order in "<>":
            data = struct.pack(order + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            data += struct.pack(order + "IIII", 1700000000, 250000, 3, 60) + b"abc"
            self.assertEqual(list(pcapfile.read(io.BytesIO(data))), self.packets[:1])
            self.assertEqual(list(pcapfile.read(io.BytesIO(data[:-1]))), [])

    def test_other_and_damaged_files(self):
        with self.assertRaises(pcapfile.CaptureError):
            pcapfile.read(io.BytesIO(b"GIF89a"))
        stream = io.BytesIO()
        pcapfile.write(stream, self.packets * 3)
        rng = random.Random(3)
        for _ in range(3000):
            broken = bytearray(stream.getvalue())
            for _ in range(3):
                broken[rng.randrange(4, len(broken))] = rng.randrange(256)
            try:
                list(pcapfile.read(io.BytesIO(bytes(broken))))
            except pcapfile.CaptureError:
                pass


class NetworkTests(unittest.TestCase):
    def setUp(self):
        self.network = filled(sample(), demo.OWN_ADDRESSES)
        self.devices = {d["label"]: d for d in self.network.map()["devices"]}

    def test_devices_are_recognized(self):
        self.assertEqual(self.devices["me"]["kind"], "self")
        self.assertEqual(self.devices["Router"]["addresses"],
                         ["192.168.10.1", "192.168.20.1"])
        self.assertEqual(self.devices["file-server"]["kind"], "device")
        self.assertEqual(self.devices["www.example.com"]["kind"], "remote")
        self.assertEqual(self.devices["Everyone"]["kind"], "everyone")

    def test_outside_traffic_goes_through_the_router(self):
        router, outside = demo.ROUTER[1], self.devices["www.example.com"]["id"]
        links = [i for i in self.network.map()["links"] if outside in (i["a"], i["b"])]
        self.assertTrue(links)
        self.assertEqual({i["via"] for i in links}, {router})

    def test_map_counts_every_byte(self):
        total = sum(sum(i["bytes"]) for i in self.network.map(by_total=True)["links"])
        self.assertEqual(total, self.network.total_bytes)

    def test_one_device_with_several_addresses(self):
        mac = demo.LAPTOP[1]
        network = filled([demo.ping(demo.LAPTOP, demo.DEVICES["db-server"]),
                          demo.ping(("192.168.10.99", mac), demo.DEVICES["db-server"])])
        device = next(d for d in network.map()["devices"] if d["id"] == mac)
        self.assertEqual(device["addresses"], ["192.168.10.20", "192.168.10.99"])

    def test_filters(self):
        rows, _ = self.network.rows("dns -answer")
        self.assertTrue(rows)
        self.assertTrue(all(r["proto"] == "DNS" and "Asks" in r["info"] for r in rows))
        rows, _ = self.network.rows("port:5432")
        self.assertEqual({r["proto"] for r in rows}, {"PostgreSQL"})
        server = self.devices["db-server"]["id"]
        rows, _ = self.network.rows(device=server, peer="self")
        self.assertEqual({r["proto"] for r in rows}, {"ICMP"})

    def test_what_a_device_receives(self):
        tv = demo.DEVICES["meeting-room-tv"]
        both = self.network.rows(device=tv[1], limit=3000)[0]
        received = self.network.rows(device=tv[1], way="received", limit=3000)[0]
        sent = self.network.rows(device=tv[1], way="sent", limit=3000)[0]
        self.assertEqual({(r["dst_mac"], r["vlan"]) for r in received}, {(tv[1], "20")})
        self.assertEqual({r["src_mac"] for r in sent}, {tv[1]})
        self.assertEqual(sorted(r["id"] for r in received + sent), [r["id"] for r in both])
        self.assertTrue(all(r["payload"] for r in received if r["proto"] != "ARP"))

    def test_vlans(self):
        self.assertEqual(self.devices["file-server"]["vlans"], [10])
        self.assertEqual(self.devices["Router"]["vlans"], [10, 20])
        self.assertEqual(self.devices["www.example.com"]["vlans"], [])
        self.assertEqual({r["vlan"] for r in self.network.rows("vlan:20")[0]}, {"20"})
        self.assertEqual({r["vlan"] for r in self.network.rows("-vlan:20")[0]}, {"10"})
        mac = demo.DEVICES["db-server"][1]
        self.assertTrue(all(mac in (r["src_mac"], r["dst_mac"]) for r in self.network.rows(mac)[0]))

    def test_macs_are_those_of_the_card_that_sent_it(self):
        frame = demo.arp((demo.ROUTER[0], "02:00:00:00:00:99"), demo.LAPTOP, reply=True)
        frame = frame[:6] + demo.mac_bytes(demo.LAPTOP[1]) + frame[12:]
        self.assertEqual(filled([frame]).rows()[0][0]["src_mac"], demo.LAPTOP[1])

    def test_paging_reaches_every_packet_once(self):
        seen, before, more = [], 0, True
        while more:
            rows, more = self.network.rows(before=before)
            seen = [r["id"] for r in rows] + seen
            before = seen[0]
        self.assertEqual(seen, list(range(1, 3001)))

    def test_web_server_on_an_unusual_port(self):
        server = demo.DEVICES["web-server"]
        network = filled([
            demo.tcp(demo.LAPTOP, 40000, server, 8088, payload=b"GET / HTTP/1.1\r\n\r\n"),
            demo.tcp(server, 8088, demo.LAPTOP, 40000, payload=b"the page")])
        self.assertEqual([r["proto"] for r in network.rows()[0]], ["HTTP", "HTTP"])

    def test_crowded_network_is_limited(self):
        frames = [demo.tcp(demo.LAPTOP, 40000, ("203.0.%d.%d" % (n // 250, n % 250 + 1),
                                                demo.ROUTER[1]), 443) for n in range(6000)]
        network = filled(frames)
        result = network.map()
        self.assertLessEqual(len(result["devices"]), 28)
        self.assertGreater(result["hidden"]["remote"], 4000)
        self.assertEqual(network.total, 6000)


class RouterTests(unittest.TestCase):
    """The router that the computer uses, as it is known from the system."""
    IP, MAC = demo.ROUTER
    GROUP = ("239.255.255.250", "01:00:5e:7f:ff:fa")

    def devices(self, frames, router, link=1, own=demo.OWN_ADDRESSES):
        network = Network()
        network.reset(own, "me", 0, router)
        for data in frames:
            network.add(packet(data[14:] if link == 101 else data, link=link))
        return {d["id"]: d for d in network.map()["devices"]}

    def quiet(self, *senders):
        return [demo.udp(sender, 50000, self.GROUP, 1900, b"M-SEARCH") for sender in senders]

    def test_shown_without_any_outside_traffic(self):
        frames = self.quiet(demo.DEVICES["db-server"], demo.ROUTER)
        self.assertEqual(self.devices(frames, ((), None))[self.MAC]["kind"], "device")
        for mac in (self.MAC, None):
            found = self.devices(frames, ([self.IP], mac))
            self.assertEqual(found[self.MAC]["kind"], "router")
            self.assertEqual(found[self.MAC]["addresses"], [self.IP])
            self.assertEqual(len(found), 3)

    def test_shown_while_it_is_silent(self):
        frames = self.quiet(demo.DEVICES["db-server"])
        self.assertEqual(self.devices(frames, ([self.IP], self.MAC))[self.MAC]["note"], self.IP)
        self.assertEqual(self.devices(frames, ([self.IP], None))[self.IP]["kind"], "router")
        self.assertEqual(self.devices([], ([self.IP], self.MAC)), {})

    def test_only_one_router_when_its_mac_is_learned_from_traffic(self):
        frames = [demo.tcp(demo.LAPTOP, 40000, ("198.51.100.1", self.MAC), 443)]
        found = self.devices(frames, ([self.IP], None))
        self.assertEqual([d["id"] for d in found.values() if d["kind"] == "router"], [self.MAC])

    def test_captures_without_macs(self):
        frames = [demo.tcp(demo.LAPTOP, 40000, ("198.51.100.1", self.MAC), 443)]
        for mac in (self.MAC, None):
            found = self.devices(frames, ([self.IP], mac), link=101)
            self.assertEqual(found["198.51.100.1"]["gateway"], mac or self.IP)
            self.assertEqual(found[mac or self.IP]["kind"], "router")

    def test_one_outside_ipv6_network_is_not_the_router_itself(self):
        def six(src, dst):
            macs = b"".join(bytes.fromhex(m.replace(":", "")) for m in (self.MAC, demo.LAPTOP[1]))
            return (macs + b"\x86\xdd" + struct.pack("!IHBB", 6 << 28, 8, 17, 64)
                    + socket.inet_pton(socket.AF_INET6, src)
                    + socket.inet_pton(socket.AF_INET6, dst) + struct.pack("!HHHH", 9, 9, 8, 0))
        me = "2001:db8:1::20"
        frames = [demo.ping(demo.LAPTOP, demo.ROUTER), six(me, "2001:db8:2::1"),
                  six(me, "2001:db8:1::1")]
        found = self.devices(frames, ([self.IP], self.MAC), own=[demo.LAPTOP[0], me])
        self.assertEqual(found["2001:db8:2::1"]["kind"], "remote")
        self.assertEqual(found[self.MAC]["addresses"], [self.IP, "2001:db8:1::1"])

    def test_what_the_system_says(self):
        tables = {
            "/proc/net/route": "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU\n"
                               "wlan9 00000000 {0} 0003 0 0 600 00000000 0\n"
                               "eth9 00000000 {1} 0003 0 0 100 00000000 0\n"
                               "eth9 {1} 00000000 0001 0 0 100 {1} 0\n"
                               "tun9 00000000 00000000 0001 0 0 900 00000000 0\n".format(*(
                                   "%08X" % struct.unpack("=I", socket.inet_aton(a))
                                   for a in ("192.168.1.254", "192.168.2.1"))),
            "/proc/net/ipv6_route": "{0} 00 {0} 00 fe80{1}1 00000258 1 0 00000003 wlan9\n"
                                    "{0} 00 {0} 00 {0} ffffffff 1 0 00200200 lo\n".format(
                                        "0" * 32, "0" * 27),
            "/proc/net/arp": "IP address HW type Flags HW address Mask Device\n"
                             "192.168.1.254 0x1 0x2 02:00:00:00:00:FE * wlan9\n"
                             "192.168.2.1 0x1 0x0 00:00:00:00:00:00 * eth9\n"}
        with unittest.mock.patch("network_map.open", lambda path: io.StringIO(tables[path]),
                                 create=True):
            routers = network_map.default_routers()
            self.assertEqual(list(routers.items()), [
                ("eth9", ["192.168.2.1"]), ("wlan9", ["192.168.1.254", "fe80::1"]),
                ("tun9", [])])
            self.assertEqual(network_map.mac_of("192.168.1.254", "wlan9"), "02:00:00:00:00:fe")
            self.assertIsNone(network_map.mac_of("192.168.2.1", "eth9"))


A, B, C = demo.LAPTOP, demo.DEVICES["web-server"], demo.DEVICES["file-server"]
SITE = demo.site("www.example.com")


def dhcp_offer(server):
    body = bytearray(demo.dhcp_request(A, "x"))
    body[0], body[242] = 2, 2
    return demo.udp(server, 67, A, 68, bytes(body))


def login_request(user):
    return b"GET / HTTP/1.1\r\nAuthorization: Basic " + user + b"\r\n\r\n"


def warnings(timed, own=(), speed=0):
    """Feed (time, packet) pairs in, and return {rule: finding}."""
    network = Network()
    network.reset(own, "me" if own else "", speed)
    for when, data in timed:
        network.add(packet(data, when=1000 + when))
    network.map()  # Fills in the names, so mistakes in the texts show up here.
    return {f.rule: f for f in network.watcher.findings.values()}


class WarningTests(unittest.TestCase):
    def syn(self, src, dst, port, source=40000):
        return demo.tcp(src, source, dst, port, demo.SYN)

    def transfer(self, packets, lose_every=0, gap=0.01):
        now, talk = 0, demo.Conversation(random.Random(4), A, C, 445)
        for data in talk.open():
            yield now, data
        for number in range(packets):
            now += gap
            seq, ack = talk.next[False], talk.next[True]
            yield now, talk.send(False, bytes(1000))
            if lose_every and number % lose_every == 0:
                now += gap
                yield now, talk.again(False, seq, ack, bytes(1000))

    def test_ordinary_traffic_is_quiet(self):
        rng, timed, now = random.Random(5), [], 0
        for data in demo.opening():
            timed.append((now, data))
        login = demo.Conversation(rng, A, B, 22)
        for _ in range(600):
            for data in demo.activity(rng, login):
                now += 0.01
                timed.append((now, data))
        self.assertEqual(warnings(timed, demo.OWN_ADDRESSES, 10**9), {})

    def test_scan_and_sweep(self):
        found = warnings((i / 10, self.syn(A, B, 100 + i)) for i in range(20))
        self.assertEqual((set(found), found["scan"].level), ({"scan"}, "high"))
        # Spread over a long time, the same number isn't a scan.
        self.assertEqual(warnings((i * 10, self.syn(A, B, 100 + i)) for i in range(20)), {})
        found = warnings((i / 10, demo.arp(A, ("192.168.10.%d" % (i + 100), B[1])))
                         for i in range(40))
        self.assertEqual(set(found), {"sweep"})

    def test_many_websites_are_not_a_sweep(self):
        self.assertEqual(warnings(
            (i / 10, self.syn(A, ("198.51.100.%d" % i, demo.ROUTER[1]), 443))
            for i in range(1, 100)), {})

    def test_password_guessing(self):
        found = warnings((i, self.syn(A, B, 22, 40000 + i)) for i in range(15))
        self.assertEqual(set(found), {"login"})

    def test_flood_of_connections(self):
        flood = [(i / 500, self.syn(("198.51.%d.%d" % (i // 250, i % 250 + 1), demo.ROUTER[1]),
                                    B, 80)) for i in range(1000)]
        self.assertEqual(set(warnings(flood)), {"flood"})
        busy = []
        for i in range(1000):
            talk = demo.Conversation(random.Random(i), SITE, B, 80)
            busy += [(i / 500, data) for data in talk.open()]
        self.assertNotIn("flood", warnings(busy))

    def test_address_takeover(self):
        fake = (demo.ROUTER[0], C[1])
        real, false = demo.arp(demo.ROUTER, A, True), demo.arp(fake, A, True)
        self.assertEqual(warnings([(0, real), (1, real)]), {})
        self.assertEqual(warnings([(0, real), (1, false)])["arp"].level, "medium")
        self.assertEqual(warnings([(0, real), (1, false), (2, real)])["arp"].level, "high")
        self.assertEqual(warnings([(0, real), (900, false)]), {})

    def test_two_dhcp_servers(self):
        self.assertEqual(warnings([(0, dhcp_offer(demo.ROUTER)), (1, dhcp_offer(demo.ROUTER))]), {})
        self.assertEqual(set(warnings([(0, dhcp_offer(demo.ROUTER)), (1, dhcp_offer(B))])),
                         {"dhcp"})

    def test_unencrypted_passwords_are_reported_but_not_shown(self):
        for port, payload in ((21, b"PASS secret1\r\n"), (80, login_request(b"secret1"))):
            found = warnings([(0, demo.tcp(A, 40000, B, port, payload=payload))])
            self.assertEqual((found["clear"].src, found["clear"].dst), (A[0], B[0]))
            self.assertNotIn("secret1", found["clear"].seen)
        found = warnings([(0, demo.tcp(B, 23, A, 40000, payload=b"Password: "))])
        self.assertEqual((found["clear"].src, found["clear"].dst), (A[0], B[0]))

    def test_odd_names(self):
        timed = [(i, demo.udp(A, 5000 + i, demo.ROUTER, 53, demo.dns(
            "%s%040d.t.example.com" % ("x" * 10, i)))) for i in range(40)]
        self.assertEqual(set(warnings(timed)), {"names"})

    def test_lost_packets(self):
        self.assertEqual(warnings(self.transfer(400)), {})
        self.assertEqual(warnings(self.transfer(1000, 100)), {})
        self.assertEqual(warnings(self.transfer(400, 20))["resent"].level, "medium")
        self.assertEqual(warnings(self.transfer(400, 5))["resent"].level, "high")

    def test_order_and_duplicates_are_not_loss(self):
        def part(number):
            return demo.tcp(A, 40000, B, 80, payload=bytes(1000), seq=1 + number * 1000)
        swapped, doubled = [], []
        for i in range(0, 200, 2):
            swapped += [(i / 100, part(i + 1)), (i / 100 + 0.0005, part(i))]
            doubled += [(i / 100, part(i)), (i / 100 + 0.0001, part(i))]
        self.assertEqual(warnings(swapped), {})
        self.assertEqual(warnings(doubled), {})
        # Quick repairs on a fast network: the gap is filled while other data goes past.
        fast = []
        for start in range(0, 200, 10):
            order = [n for n in range(10) if n != 2] + [2]
            fast += [((start + at) / 10000, part(start + n)) for at, n in enumerate(order)]
        self.assertEqual(set(warnings(fast)), {"resent"})

    def test_sequence_numbers_that_start_over(self):
        size, first = 1000, 2**32 - 5000
        self.assertEqual(warnings(
            (i / 100, demo.tcp(A, 40000, B, 80, payload=bytes(size),
                               seq=(first + i * size) % 2**32)) for i in range(100)), {})

    def test_full_buffer(self):
        frame = bytearray(demo.tcp(A, 40000, B, 80, demo.ACK))
        frame[48:50] = b"\0\0"
        self.assertEqual(set(warnings((i, bytes(frame)) for i in range(6))), {"buffer"})

    def test_slow_and_silent_services(self):
        def answers(delay):
            for i in range(8):
                yield i, self.syn(A, SITE, 443, 40000 + i)
                yield i + delay, demo.tcp(SITE, 443, A, 40000 + i, demo.SYN_ACK)
        self.assertEqual(warnings(answers(0.05)), {})
        self.assertEqual(set(warnings(answers(0.6))), {"slow"})
        lookups = []
        for i in range(8):
            lookups += [(i, demo.udp(A, 5000, demo.ROUTER, 53, demo.dns("a.example.com", None, i))),
                        (i + 0.5, demo.udp(demo.ROUTER, 53, A, 5000,
                                           demo.dns("a.example.com", "192.0.2.1", i)))]
        self.assertEqual(set(warnings(lookups)), {"slow-dns"})
        self.assertEqual(set(warnings((i, self.syn(A, B, 443)) for i in range(8))), {"silent"})

    def test_full_card_and_broadcast_storm(self):
        busy = list(self.transfer(1000))  # About 0.8 Mbit/s for ten seconds.
        self.assertEqual(set(warnings(busy, speed=9 * 10**5)), {"full"})
        self.assertEqual(warnings(busy, speed=10**7), {})
        storm = ((i / 1000, demo.udp(A, 137, demo.everyone(), 137, b"")) for i in range(5000))
        self.assertEqual(set(warnings(storm)), {"storm"})

    def test_badges_and_filter_target(self):
        network = Network()
        for i in range(20):
            network.add(packet(self.syn(A, B, 100 + i), when=1000 + i / 10))
        result = network.map()
        finding = result["findings"][0]
        self.assertEqual((finding["device"], finding["peer"]), (A[1], B[1]))
        self.assertEqual({d["id"]: d["warning"] for d in result["devices"]}, {A[1]: 2, B[1]: 0})
        self.assertIn(A[0], finding["seen"])


class LookupTests(unittest.TestCase):
    def setUp(self):
        self.network = Network()
        for number in (20, 30, 40):
            self.network.add(packet(demo.tcp(demo.LAPTOP, 40000, (
                "198.51.100.%d" % number, demo.ROUTER[1]), 443)))
        self.network.add(packet(demo.udp(demo.ROUTER, 53, demo.LAPTOP, 40000,
                                         demo.dns("www.example.com", "198.51.100.20"))))
        self.asked = []

    def ask(self, address):
        self.asked.append(address)
        return "" if address.endswith(".40") else "host.example.net"

    def labels(self):
        return {d["addresses"][0]: (d["label"], d["looked_up"])
                for d in self.network.map()["devices"] if d["kind"] == "remote"}

    def test_only_unnamed_outside_addresses_are_asked_for_once(self):
        lookup = Lookup(self.network, ask=self.ask)
        for _ in range(3):
            lookup.name(self.network.map()["devices"])
            wait_for(lambda: "198.51.100.30" in self.network.looked_up)
        wait_for(lambda: len(self.asked) == 2)
        self.assertEqual(sorted(self.asked), ["198.51.100.30", "198.51.100.40"])
        self.assertEqual(self.labels(), {
            "198.51.100.20": ("www.example.com", False),
            "198.51.100.30": ("host.example.net", True),
            "198.51.100.40": ("198.51.100.40", False)})
        self.assertIn("host.example.net", [r["dst"] for r in self.network.rows()[0]])
        lookup.switch(False)
        self.assertEqual(self.labels()["198.51.100.30"], ("198.51.100.30", False))
        lookup.switch(True)
        lookup.name(self.network.map()["devices"])
        self.assertEqual(self.labels()["198.51.100.30"], ("host.example.net", True))
        self.assertEqual(len(self.asked), 2)

    def test_nothing_is_asked_when_off(self):
        lookup = Lookup(self.network, on=False, ask=self.ask)
        lookup.name(self.network.map()["devices"])
        time.sleep(0.1)
        self.assertEqual(self.asked, [])

    def test_a_name_from_the_traffic_wins(self):
        self.network.looked_up["198.51.100.20"] = "host.example.net"
        self.assertEqual(self.labels()["198.51.100.20"], ("www.example.com", False))


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.source = network_map.Source(filled(sample(200)), lookup=False)
        self.server = network_map.Server(0, self.source)
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()

    def tearDown(self):
        self.source.stop()
        self.server.shutdown()
        self.server.server_close()

    def call(self, path, data=None, key=None):
        request = urllib.request.Request(
            "http://127.0.0.1:%d%s" % (self.server.server_address[1], path), data=data,
            headers={"X-Key": self.server.key if key is None else key})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=10) as reply:
            return reply.read()

    def refused(self, *args, **options):
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.call(*args, **options)
        with caught.exception as error:
            return error.code

    def test_the_key_is_needed(self):
        for path in ("/api/state", "/api/save", "/api/packet?id=1"):
            self.assertEqual(self.refused(path, key="wrong"), 403)
        self.assertEqual(self.refused("/api/sample", data=b"", key=""), 403)
        self.assertEqual(self.refused("/api/lookup?on=1", data=b"", key=""), 403)
        self.assertIn(b"Network map", self.call("/", key=""))
        self.assertEqual(self.refused("/../network_map.py"), 404)

    def test_save_then_open(self):
        saved = self.call("/api/save")
        self.call("/api/open?name=mine.pcapng", data=saved)
        state = json.loads(self.call("/api/state").decode())
        self.assertEqual((state["total"], state["status"]["mode"]), (200, "file"))
        self.assertEqual(self.refused("/api/open?name=x", data=b"not a capture"), 400)
        self.assertEqual(json.loads(self.call("/api/state").decode())["total"], 200)

    def test_packet_details(self):
        answer = json.loads(self.call("/api/packet?id=1").decode())
        self.assertEqual([layer["title"] for layer in answer["layers"]],
                         ["Ethernet", "VLAN tag", "IPv4", "UDP", "DHCP", "Payload"])
        self.assertEqual((answer["src_mac"], answer["dst_mac"], answer["vlan"], answer["payload"]),
                         (demo.DEVICES["file-server"][1], "ff:ff:ff:ff:ff:ff", "10", "DHCP message"))
        self.assertEqual(self.refused("/api/packet?id=9999"), 404)
        self.assertEqual(self.refused("/api/packet?id=x"), 400)

    def test_capture_without_rights_or_card(self):
        self.assertEqual(self.refused("/api/start?interface=nothere", data=b""), 400)
        self.assertEqual(self.refused("/api/start?interface=lo", data=b""), 400)


@unittest.skipUnless(os.geteuid() == 0, "capturing needs root")
class CaptureTests(unittest.TestCase):
    def test_real_packets_arrive_once(self):
        source = network_map.Source(Network())
        self.assertTrue(source.start_helper())
        try:
            source.start("lo")
            wait_for(lambda: source.status["mode"] == "live")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind(("127.0.0.1", 0))
                sock.sendto(b"hello", ("127.0.0.1", 9))
                only = "port:{} -icmp".format(sock.getsockname()[1])
            rows = wait_for(lambda: source.network.rows(only)[0])
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["vlan"], "")
        finally:
            source.helper.stdin.close()
            self.assertEqual(source.helper.wait(5), 0)


class VlanTagTests(unittest.TestCase):
    def test_a_tag_that_was_taken_out_is_put_back(self):
        def notes(status, tag, kind):
            return [(capture.SOL_PACKET, capture.PACKET_AUXDATA,
                     capture.AUXDATA.pack(status, 60, 60, 0, 14, tag, kind))]
        frame = demo.ping(demo.LAPTOP, demo.ROUTER)
        self.assertEqual(capture.with_vlan(frame, notes(1, 0, 0)), frame)
        self.assertEqual(capture.with_vlan(frame, []), frame)
        self.assertEqual(packet(capture.with_vlan(frame, notes(0x51, 10, 0x8100))).vlan, "10")
        self.assertEqual(packet(capture.with_vlan(frame, notes(0x11, 10, 0))).vlan, "10")


def wait_for(check):
    for _ in range(100):
        if check():
            break
        time.sleep(0.05)
    return check()


if __name__ == "__main__":
    unittest.main()
