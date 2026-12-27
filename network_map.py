#!/usr/bin/env python3
"""Show live network traffic as a map in the browser, with a packet list below it.

The web page is only offered to this computer, and only to whoever has the private
link that is printed at the start. Reading from a network card needs root, so that
part runs on its own (capture.py) and everything else runs as the normal user.
"""
import argparse
import fcntl
import hmac
import io
import json
import os
import secrets
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import capture
import demo
import pcapfile
from lookup import Lookup
from network import Network
from packets import Packet

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
MAX_UPLOAD = 512 * 1024 * 1024
SIOCGIFADDR = 0x8915


def default_routers():
    """Return {card: [addresses of its router]}, starting with the card used for the internet.

    A card without a router address, such as most VPNs, has an empty list.
    """
    routes = []
    try:
        with open("/proc/net/route") as table:
            for line in list(table)[1:]:
                card, target, router, _, _, _, metric, mask = line.split()[:8]
                if int(target, 16) == int(mask, 16) == 0:
                    address = socket.inet_ntoa(struct.pack("=I", int(router, 16)))
                    routes.append((4, int(metric), card, address))
    except (OSError, ValueError):
        pass
    try:
        with open("/proc/net/ipv6_route") as table:
            for line in table:
                target, size, _, _, router, metric, _, _, _, card = line.split()
                if int(target, 16) == int(size, 16) == 0 and card != "lo":
                    address = socket.inet_ntop(socket.AF_INET6, bytes.fromhex(router))
                    routes.append((6, int(metric, 16), card, address))
    except (OSError, ValueError):
        pass
    found = {}
    for _, _, card, address in sorted(routes):
        known = found.setdefault(card, [])
        if address not in ("0.0.0.0", "::") and address not in known:
            known.append(address)
    return found


def mac_of(address, card):
    """The MAC of a device this computer has talked to, or None. This asks nobody."""
    try:
        with open("/proc/net/arp") as table:
            for line in table:
                words = line.split()
                if words[0] == address and words[-1] == card and int(words[2], 16) & 2:
                    return words[3].lower()
    except OSError:
        pass
    return None


def interfaces():
    """List the network cards with their addresses: the one for the internet, then the busiest."""
    internet = next(iter(default_routers()), None)
    six = {}
    try:
        with open("/proc/net/if_inet6") as table:
            for line in table:
                raw, _, _, _, _, name = line.split()
                six.setdefault(name, []).append(
                    socket.inet_ntop(socket.AF_INET6, bytes.fromhex(raw)))
    except OSError:
        pass
    found = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for _, name in socket.if_nameindex():
            addresses = []
            try:
                reply = fcntl.ioctl(sock, SIOCGIFADDR, struct.pack("256s", name.encode()))
                addresses.append(socket.inet_ntoa(reply[20:24]))
            except OSError:
                pass  # It has no IPv4 address.
            folder = os.path.join("/sys/class/net", name)
            found.append({"name": name, "addresses": addresses + six.get(name, []),
                          "up": _read(folder, "operstate") in ("up", "unknown"),
                          "received": int(_read(folder, "statistics/rx_bytes") or 0)})
    found.sort(key=lambda i: (i["name"] == "lo", not i["up"], i["name"] != internet,
                              not i["addresses"],
                              -i["received"]))
    return found


def _read(folder, name):
    try:
        with open(os.path.join(folder, name)) as handle:
            return handle.read().strip()
    except OSError:
        return ""


def card_speed(name):
    """The speed of a network card in bits a second, or 0 if it doesn't say."""
    try:
        return max(0, int(_read(os.path.join("/sys/class/net", name), "speed") or 0)) * 10**6
    except ValueError:
        return 0


class Source:
    """Feeds packets into the network from a card, a file or the made-up sample."""

    def __init__(self, network, lookup=True):
        self.network = network
        self.lookup = Lookup(network, lookup)
        self.port = None         # Our own web port, to leave out on the loopback card.
        self.helper = None
        self.helper_ready = threading.Event()
        self.lock = threading.Lock()
        self.sample_stop = None
        self.status = {"mode": "idle", "title": "", "error": "", "dropped": 0,
                       "internet": None}

    def set(self, **changes):
        self.status = dict(self.status, **changes)

    # Capturing

    def start_helper(self):
        """Start the part that needs root. Returns whether it is running."""
        command = [sys.executable, "-I", os.path.join(HERE, "capture.py")]
        if os.geteuid() != 0:
            print("Capturing needs admin rights. Enter your password, or press Ctrl+C to")
            print("only open saved captures and the sample.", flush=True)
            command = ["sudo", "--"] + command
        try:
            self.helper = subprocess.Popen(command, stdin=subprocess.PIPE,
                                           stdout=subprocess.PIPE)
        except OSError as error:
            print("Can't start the capture: {}".format(error))
            return False
        threading.Thread(target=self._listen, args=(self.helper,), daemon=True).start()
        try:
            self.helper_ready.wait()
        except KeyboardInterrupt:
            print()
        return self.can_capture()

    def can_capture(self):
        return bool(self.helper_ready.is_set() and self.helper and self.helper.poll() is None)

    def _listen(self, helper):
        stream = helper.stdout
        link = 1
        while True:
            header = stream.read(capture.HEADER.size)
            if len(header) < capture.HEADER.size:
                break
            kind, when, length, stored = capture.HEADER.unpack(header)
            data = stream.read(stored)
            if len(data) < stored:
                break
            if kind == capture.PACKET:
                if self.status["mode"] == "live":
                    packet = Packet(when, link, length, data)
                    if not self._is_ours(packet):
                        self.network.add(packet)
                continue
            note = json.loads(data.decode())
            if note["event"] == "ready":
                self.helper_ready.set()
            elif note["event"] == "started":
                link = note["link"]
                card, routers = note["interface"], default_routers()
                own = [a for i in interfaces() for a in i["addresses"]]
                mine = routers.get(card, [])
                self.network.reset(own, socket.gethostname().split(".")[0], card_speed(card),
                                   (mine, next(filter(None, (mac_of(a, card) for a in mine)),
                                               None)))
                self.set(mode="live", title=card, error="", dropped=0,
                         internet=next(iter(routers), None))
            elif note["event"] == "dropped":
                self.set(dropped=note["count"])
            elif note["event"] == "error":
                self.set(mode="stopped" if self.network.total else "idle", error=note["text"])
        helper.wait()
        if self.status["mode"] == "live":
            self.set(mode="stopped", error="The capture ended unexpectedly.")
        self.helper_ready.set()  # Don't keep start_helper() waiting if sudo was refused.

    def _is_ours(self, packet):
        """Leave out this page's own traffic, or watching it would create more."""
        return (self.port in (packet.sport, packet.dport)
                and packet.src == packet.dst_shown == "127.0.0.1")

    def _tell_helper(self, line):
        self.helper.stdin.write(line.encode() + b"\n")
        self.helper.stdin.flush()

    # What the buttons do

    def stop(self):
        with self.lock:
            self._stop()

    def _stop(self):
        if self.sample_stop:
            self.sample_stop.set()
            self.sample_stop = None
        if self.status["mode"] == "live" and self.can_capture():
            self._tell_helper("stop")
        if self.status["mode"] in ("live", "sample"):
            self.set(mode="stopped")

    def start(self, interface):
        if interface not in [i["name"] for i in interfaces()]:
            raise ValueError("There is no network card with that name.")
        if not self.can_capture():
            raise ValueError("Capturing is off, because admin rights weren't given. "
                             "Close this and run it again to turn it on.")
        with self.lock:
            self._stop()
            self.set(error="")
            self._tell_helper("start " + interface)

    def start_sample(self):
        with self.lock:
            self._stop()
            self.network.reset(demo.OWN_ADDRESSES, demo.OWN_NAME)
            self.set(mode="sample", title="Invented sample network", error="", dropped=0)
            stopped = self.sample_stop = threading.Event()

            def add(when, link, data):
                if not stopped.is_set():
                    self.network.add(Packet(when, link, len(data), data))
            threading.Thread(target=demo.play, args=(add, stopped), daemon=True).start()

    def open(self, stream, name):
        with self.lock:
            packets = pcapfile.read(stream)  # Refuses other files before anything is cleared.
            self._stop()
            self.network.reset()
            self.set(mode="file", title=name, error="", dropped=0)
            try:
                for when, link, length, data in packets:
                    self.network.add(Packet(when, link, length, data))
            except pcapfile.CaptureError as error:
                self.set(error="{} Showing the part that could be read.".format(error))


class Server(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True

    def __init__(self, port, source):
        super().__init__(("127.0.0.1", port), Handler)
        self.source = source
        self.key = secrets.token_urlsafe(24)
        source.port = self.server_address[1]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60

    def log_message(self, *args):
        pass

    def reply(self, body, kind="application/json", status=200):
        if kind == "application/json":
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; img-src 'self' data:; base-uri 'none'; "
                         "form-action 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def fail(self, text, status=400):
        self.close_connection = True  # There may be an upload that wasn't read.
        self.reply({"error": text}, status=status)

    def allowed(self):
        given = self.headers.get("X-Key", "").encode("utf-8", "replace")
        return hmac.compare_digest(given, self.server.key.encode())

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path in STATIC:
            name, kind = STATIC[url.path]
            with open(os.path.join(HERE, "static", name), "rb") as handle:
                self.reply(handle.read(), kind)
            return
        if not self.allowed():
            self.fail("Open the private link that was printed in the terminal.", 403)
            return
        query = {name: values[0] for name, values in parse_qs(url.query).items()}
        try:
            self.answer(url.path, query)
        except ValueError:
            self.fail("That request wasn't understood.")

    def answer(self, path, query):
        source, network = self.server.source, self.server.source.network
        if path == "/api/interfaces":
            self.reply({"interfaces": interfaces(), "can_capture": source.can_capture()})
        elif path == "/api/state":
            generation = network.generation
            fresh = query.get("generation") != str(generation)
            rows, more = network.rows(
                query.get("filter", ""), query.get("device", ""), query.get("peer", ""),
                way=query.get("way", ""), after=0 if fresh else int(query.get("after", 0)))
            status = source.status
            drawn = network.map(by_total=status["mode"] == "file")
            if status["mode"] != "sample":  # Its addresses are invented.
                source.lookup.name(drawn["devices"])
            self.reply({
                "generation": generation, "status": status, "rows": rows, "more": more,
                "map": drawn, "lookup": source.lookup.on,
                "total": network.total, "total_bytes": network.total_bytes,
                "last_id": network.total,
                "seconds": max(0, network.last_time - network.first_time)})
        elif path == "/api/earlier":
            rows, more = network.rows(
                query.get("filter", ""), query.get("device", ""), query.get("peer", ""),
                way=query.get("way", ""), before=int(query.get("before", 0)))
            self.reply({"rows": rows, "more": more})
        elif path == "/api/packet":
            packet = network.packet(int(query.get("id", 0)))
            if packet is None:
                self.fail("That packet is no longer kept. Only the latest ones are.", 404)
                return
            full = Packet(packet.time, packet.link, packet.length, packet.data, detail=True)
            self.reply(dict(network.inspect(packet), time=packet.time, info=full.info,
                            layers=full.layers, hex=packet.data[:4096].hex(),
                            stored=len(packet.data)))
        elif path == "/api/save":
            out = io.BytesIO()
            pcapfile.write(out, network.saved())
            self.reply(out.getvalue(), "application/octet-stream")
        else:
            self.fail("Not found.", 404)

    def do_POST(self):
        if not self.allowed():
            self.fail("Open the private link that was printed in the terminal.", 403)
            return
        source = self.server.source
        url = urlsplit(self.path)
        query = {name: values[0] for name, values in parse_qs(url.query).items()}
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 0 <= size <= MAX_UPLOAD:
                self.fail("That file is too big. The limit is 512 MB.", 413)
                return
            with tempfile.TemporaryFile() as body:
                while size:
                    chunk = self.rfile.read(min(size, 1 << 20))
                    if not chunk:
                        return
                    body.write(chunk)
                    size -= len(chunk)
                body.seek(0)
                if url.path == "/api/start":
                    source.start(query.get("interface", ""))
                elif url.path == "/api/stop":
                    source.stop()
                elif url.path == "/api/sample":
                    source.start_sample()
                elif url.path == "/api/lookup":
                    source.lookup.switch(query.get("on") == "1")
                elif url.path == "/api/open":
                    source.open(body, query.get("name", "Saved capture"))
                else:
                    self.fail("Not found.", 404)
                    return
        except (ValueError, OSError, pcapfile.CaptureError) as error:
            self.fail(str(error))
            return
        self.reply({"ok": True})


def open_browser(link):
    """Open the link through a private file, so other users can't read it from `ps`."""
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return None
    handle, path = tempfile.mkstemp(prefix="network-map-", suffix=".html")
    with os.fdopen(handle, "w") as page:
        page.write('<!doctype html><meta http-equiv="refresh" content="0; url={}">'
                   '<a href="{}">Open the network map</a>\n'.format(link, link))
    threading.Thread(target=webbrowser.open, args=("file://" + path,), daemon=True).start()
    return path


def main():
    parser = argparse.ArgumentParser(
        description="Show live network traffic as a map in the browser.")
    parser.add_argument("file", nargs="?", help="a .pcap or .pcapng capture to open")
    parser.add_argument("--sample", action="store_true", help="start with invented traffic")
    parser.add_argument("--no-capture", action="store_true",
                        help="don't ask for admin rights; only open files and the sample")
    parser.add_argument("--no-lookup", action="store_true",
                        help="don't ask the DNS server for the names of outside addresses")
    parser.add_argument("--no-browser", action="store_true", help="only print the link")
    parser.add_argument("--port", type=int, default=8765, help="web port (default: 8765)")
    options = parser.parse_args()

    source = Source(Network(), lookup=not options.no_lookup)
    try:
        server = Server(options.port, source)
    except (OSError, OverflowError) as error:
        sys.exit("Can't use port {}: {}. Pick another one with --port.".format(
            options.port, getattr(error, "strerror", None) or error))
    if options.file:
        try:
            with open(options.file, "rb") as stream:
                source.open(stream, os.path.basename(options.file))
        except (OSError, pcapfile.CaptureError) as error:
            sys.exit("Can't open {}: {}".format(options.file, error))
    elif options.sample:
        source.start_sample()
    if not (options.no_capture or options.file or options.sample) and not source.start_helper():
        print("Capturing is off. Saved captures and the sample still work.")

    link = "http://127.0.0.1:{}/#{}".format(server.server_address[1], server.key)
    print("\nNetwork map: {}\n(press Ctrl+C to stop)".format(link), flush=True)
    # Clean up as for Ctrl+C when the terminal window is closed.
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, signal.default_int_handler)
    page = None if options.no_browser else open_browser(link)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        if page:
            os.unlink(page)
        if source.helper:
            source.helper.stdin.close()  # This is how the helper knows to exit.


if __name__ == "__main__":
    main()
