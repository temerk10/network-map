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
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import demo
import network_map
import pcapfile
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
        self.assertEqual(self.devices["Router"]["addresses"], ["192.168.10.1"])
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


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.source = network_map.Source(filled(sample(200)))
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
                         ["Ethernet", "IPv4", "UDP", "DHCP"])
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
        finally:
            source.helper.stdin.close()
            self.assertEqual(source.helper.wait(5), 0)


def wait_for(check):
    for _ in range(100):
        if check():
            break
        time.sleep(0.05)
    return check()


if __name__ == "__main__":
    unittest.main()
