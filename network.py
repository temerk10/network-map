"""Keep the packets seen so far, and work out the map of devices from them."""
import ipaddress
import threading
from collections import Counter, deque

from findings import ADVICE, HIGH, Watcher
from packets import EVERYONE, GROUP_OF, OTHER, PORTS, Packet

MAX_PACKETS = 200000            # Older packets leave the list, but still count on the map.
MAX_STORED = 128 * 1024 * 1024
MAX_ADDRESSES = 5000            # So a port or address scan can't use up the memory.
MAX_LOCAL = MAX_REMOTE = 12     # How many devices fit on the map on each side.
MAX_LINKS = 60
MAX_VLANS = 16                  # For each address, so invented tags can't use up the memory.
HALF_LIFE = 30.0                # Seconds until old traffic counts half as much.

LOCAL_NETWORKS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8",
    "0.0.0.0/8", "::1/128", "fe80::/10", "fc00::/7")]


class Address:
    """Everything seen for one IP address (or one MAC, for traffic without IP)."""

    __slots__ = ("text", "mac", "arp", "sent", "received", "packets", "local", "net", "score",
                 "last", "vlans")

    def __init__(self, text):
        self.text = text
        self.mac = None
        self.arp = False
        self.vlans = set()
        self.sent = self.received = self.packets = 0
        self.score = self.last = 0.0
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            self.local, self.net = True, None
            return
        self.local = any(ip in network for network in LOCAL_NETWORKS
                         if network.version == ip.version)
        self.net = ipaddress.ip_network((text, 24 if ip.version == 4 else 64), strict=False)

    def add_score(self, now, amount):
        self.score = faded(self, now) + amount
        self.last = max(self.last, now)


class Link:
    """The traffic between two addresses. Index 0 is first to second, 1 is back."""

    __slots__ = ("bytes", "packets", "protos", "score", "last")

    def __init__(self):
        self.bytes, self.packets, self.protos = [0, 0], [0, 0], Counter()
        self.score = self.last = 0.0

    add_score = Address.add_score


def faded(item, now):
    return item.score * 0.5 ** (max(0.0, now - item.last) / HALF_LIFE)


class Network:
    def __init__(self):
        self.lock = threading.Lock()
        self.generation = 0
        self.looked_up = {}         # address -> name, filled in by lookup.py.
        self.reset()

    def reset(self, own_addresses=(), own_name="", speed=0, router=((), None)):
        """Forget everything. own_addresses are those of the computer running this.

        router is the (addresses, MAC) of the router that this computer uses, if known.
        """
        with self.lock:
            self.generation += 1
            self.packets = deque()
            self.stored = 0
            self.total = self.total_bytes = 0
            self.first_time = self.last_time = 0.0
            self.addresses = {}
            self.links = {}
            self.names = {}
            self.reverse = {}       # The same, from address lookups seen in the traffic.
            self.services = {}   # (address, port) -> protocol recognized on a port of its own.
            self.own = set(own_addresses)
            self.own_name = own_name
            self.own_networks = {a.net for a in map(Address, self.own)
                                 if a.net and a.net.version == 6}
            self.router_addresses, self.router_mac = list(router[0]), router[1]
            self.watcher = Watcher(self.own, speed)

    # Adding packets

    def add(self, packet):
        with self.lock:
            self.total += 1
            packet.id = self.total
            self.total_bytes += packet.length
            if self.total == 1:
                self.first_time = packet.time
            self.last_time = max(self.last_time, packet.time)
            self.packets.append(packet)
            self.stored += len(packet.data)
            while len(self.packets) > MAX_PACKETS or self.stored > MAX_STORED:
                self.stored -= len(self.packets.popleft().data)

            for key, name in packet.names:
                known = self.names.setdefault(key, [])
                if name in known:
                    known.remove(name)
                known.insert(0, name)
                del known[5:]
                if len(self.names) > MAX_ADDRESSES:
                    del self.names[next(iter(self.names))]
            for key, name in packet.reverse:
                if len(self.reverse) < MAX_ADDRESSES or key in self.reverse:
                    self.reverse[key] = name
            self._recognize(packet)
            self._count(packet)
            target = self.addresses.get(packet.dst)
            packet.dst_local = bool(target and target.local)
            self.watcher.add(packet)

    def _recognize(self, p):
        """Name the rest of a conversation after a packet that showed what it is."""
        if p.sport is None or p.proto == "UDP":
            return
        ends = (p.src, p.sport), (p.dst, p.dport)
        if p.proto == "TCP":
            p.proto = self.services.get(ends[0]) or self.services.get(ends[1]) or p.proto
        elif p.sport not in PORTS and p.dport not in PORTS and p.proto in GROUP_OF:
            # The lower port is nearly always the server's.
            server = ends[p.sport > p.dport]
            if len(self.services) < MAX_ADDRESSES:
                self.services[server] = p.proto

    def _count(self, p):
        if not p.src or not p.dst:
            return
        source, target = self._address(p.src), self._address(p.dst)
        if source is None or target is None:
            return
        source.mac = p.src_mac or source.mac
        source.arp = source.arp or p.is_arp
        if p.dst != EVERYONE:
            target.mac = p.dst_mac or target.mac
        source.sent += p.length
        target.received += p.length
        for address in (source, target):
            address.packets += 1
            address.add_score(p.time, p.length)
            if len(address.vlans) < MAX_VLANS:
                address.vlans.update(p.vlans)
        if p.src == p.dst:
            return
        key, way = ((p.src, p.dst), 0) if p.src < p.dst else ((p.dst, p.src), 1)
        link = self.links.get(key)
        if link is None:
            link = self.links[key] = Link()
        link.bytes[way] += p.length
        link.packets[way] += 1
        link.protos[p.proto] += p.length
        link.add_score(p.time, p.length)

    def _address(self, text):
        address = self.addresses.get(text)
        if address is None and len(self.addresses) < MAX_ADDRESSES:
            address = self.addresses[text] = Address(text)
        return address

    # Working out who is who

    def _find_routers(self):
        """The MACs of routers: the one this computer uses, and those seen at work.

        A card that carries traffic for several outside networks is a router.
        """
        outside, inside = {}, set()
        for a in self.addresses.values():
            if a.mac and a.local:
                inside.add(a.mac)
            elif a.mac and a.text not in self.own:
                outside.setdefault(a.mac, set()).add(a.net)
        routers = set()
        for mac, nets in outside.items():
            only = next(iter(nets))
            # One IPv6 network can also be the device's own public address.
            if len(nets) > 1 or only.version == 4 or mac not in inside:
                routers.add(mac)
        used = self._router_used()
        return routers | {used} if used and self.total else routers

    def _router_used(self):
        """The MAC of the router that this computer uses, or None if it isn't known yet."""
        seen = (self.addresses[text].mac for text in self.router_addresses
                if text in self.addresses)
        return self.router_mac or next(
            (mac for mac in seen if mac and mac != "00:00:00:00:00:00"), None)

    def _devices(self):
        """Return {address: device id} and {device id: device}."""
        routers = self._find_routers()
        subnets = {a.net for a in self.addresses.values()
                   if a.local and a.mac and a.mac not in routers and a.net}
        own_macs = {a.mac for a in self.addresses.values() if a.text in self.own and a.mac}
        own_macs -= {None, "00:00:00:00:00:00"}
        belongs, devices = {}, {}
        # Some captures have no MACs, so then the router goes by its address.
        used = self._router_used() or (self.router_addresses or [None])[0]
        for text, a in self.addresses.items():
            mac = a.mac if a.mac != "00:00:00:00:00:00" else None
            is_mac = a.net is None
            if text == EVERYONE:
                key, kind = EVERYONE, "everyone"
            elif text in self.own or (mac and mac in own_macs and mac not in routers):
                key, kind = "self", "self"
            elif mac in routers:
                mine = (text in self.router_addresses or a.net in self.own_networks
                        or a.local and (is_mac or a.arp or a.net in subnets
                                        or text.lower().startswith("fe80:")))
                key, kind = ("self" if mac in own_macs else mac, "router") if mine \
                    else (text, "remote")
            elif not mac and text in self.router_addresses:
                key, kind = used, "router"
            elif a.local or mac:
                key, kind = mac or text, "device"
            else:
                key, kind = text, "remote"
            if key == "self":
                kind = "self"
            belongs[text] = key
            device = devices.get(key)
            if device is None:
                device = devices[key] = {
                    "id": key, "kind": kind, "addresses": [], "mac": mac, "score": 0.0,
                    "sent": 0, "received": 0, "packets": 0, "gateway": None, "vlans": set()}
            if kind not in ("remote", "everyone"):
                device["vlans"] |= a.vlans  # Others only show the VLAN of whoever they talk to.
            if kind == "remote" and mac in routers:
                device["gateway"] = "self" if mac in own_macs else mac
                device["mac"] = None
            elif kind == "remote" and used:
                device["gateway"] = used
            if not is_mac:
                device["addresses"].append(text)
            device["sent"] += a.sent
            device["received"] += a.received
            device["packets"] += a.packets
            device["score"] += faded(a, self.last_time)

        # A router that only passes traffic on has no address of its own to show.
        for mac in routers - own_macs:
            devices.setdefault(mac, {
                "id": mac, "kind": "router", "addresses": [], "mac": mac, "score": 0.0,
                "sent": 0, "received": 0, "packets": 0, "gateway": None, "vlans": set()})
        # The one this computer uses is there even while it has nothing to do.
        if self.total and used and used not in own_macs and (used in routers or not routers):
            device = devices.setdefault(used, {
                "id": used, "kind": "router", "addresses": [], "mac": None, "score": 0.0,
                "sent": 0, "received": 0, "packets": 0, "gateway": None, "vlans": set()})
            device["addresses"] += [t for t in self.router_addresses if t not in belongs]
        for device in devices.values():
            self._label(device)
        return belongs, devices

    def _label(self, device):
        names = list(self.names.get(device["mac"], ())) if device["mac"] else []
        for text in device["addresses"]:
            names += [n for n in self.names.get(text, ()) if n not in names]
        # What an address is registered as says less than what someone asked for, so it
        # comes last. It is often the hosting company.
        device["looked_up"] = False
        for text in device["addresses"]:
            name = self.reverse.get(text) or self.looked_up.get(text)
            if name and name not in names:
                device["looked_up"] = device["looked_up"] or not names
                names.append(name)
        device["names"] = names[:5]
        # An IPv4 address is easier to recognize than an IPv6 one.
        device["addresses"].sort(key=lambda text: (":" in text, text))
        address = device["addresses"][0] if device["addresses"] else device["mac"] or ""
        kind = device["kind"]
        if kind == "everyone":
            device["label"], device["note"] = "Everyone", "broadcast"
        elif kind == "self":
            device["label"], device["note"] = self.own_name or "This computer", address
        elif kind == "router":
            device["label"], device["note"] = names[0] if names else "Router", address
        else:
            device["label"] = names[0] if names else address
            device["note"] = address if names else ""

    def map(self, by_total=False):
        """The devices and links to draw: the busiest lately, or the busiest overall."""
        with self.lock:
            belongs, devices = self._devices()
            findings = self._findings(belongs)

            def rank(device):
                return device["sent"] + device["received"] if by_total else device["score"]

            shown, hidden = {}, {}
            for side, kinds, limit in (("local", ("self", "device"), MAX_LOCAL),
                                       ("remote", ("remote",), MAX_REMOTE),
                                       ("middle", ("router", "everyone"), 4)):
                group = sorted((d for d in devices.values() if d["kind"] in kinds),
                               key=lambda d: (d["kind"] != "self", -rank(d)))
                shown.update((d["id"], d) for d in group[:limit])
                hidden[side] = max(0, len(group) - limit)

            links = {}
            for (first, second), link in self.links.items():
                a, b = belongs[first], belongs[second]
                if a == b or a not in shown or b not in shown:
                    continue
                swap = a > b
                if swap:
                    a, b = b, a
                item = links.get((a, b))
                if item is None:
                    via = shown[a]["gateway"] or shown[b]["gateway"]
                    item = links[a, b] = {
                        "a": a, "b": b, "bytes": [0, 0], "packets": [0, 0], "score": 0.0,
                        "via": via if via in shown and via not in (a, b) else None,
                        "protos": Counter()}
                for way in (0, 1):
                    item["bytes"][way] += link.bytes[way ^ swap]
                    item["packets"][way] += link.packets[way ^ swap]
                item["protos"].update(link.protos)
                item["score"] += sum(link.bytes) if by_total else faded(link, self.last_time)

        result = []
        for item in sorted(links.values(), key=lambda i: -i["score"])[:MAX_LINKS]:
            groups = Counter()
            for proto, size in item["protos"].items():
                groups[GROUP_OF.get(proto, OTHER)] += size
            item["group"] = groups.most_common(1)[0][0]
            item["protos"] = item["protos"].most_common(6)
            result.append(item)
        for device in shown.values():
            device["warning"] = max(
                (f["level"] == HIGH) + 1 for f in findings if f["device"] == device["id"]
            ) if any(f["device"] == device["id"] for f in findings) else 0
            device["vlans"] = sorted(device["vlans"])
            device["address_count"] = len(device["addresses"])
            device["addresses"] = device["addresses"][:8]
        return {"devices": list(shown.values()), "links": result, "hidden": hidden,
                "findings": findings}

    def _findings(self, belongs):
        """The warnings, worst and newest first, with names in place of addresses."""
        found = []
        for number, f in enumerate(self.watcher.findings.values()):
            names = {"src": self._name(f.src) if f.src else "",
                     "dst": "everyone" if f.dst == EVERYONE
                     else self._name(f.dst) if f.dst else ""}
            found.append({
                "id": number, "kind": f.kind, "level": f.level,
                "title": f.title.format(**names), "seen": f.seen.format(**names),
                "advice": ADVICE[f.rule].format(**names),
                # Badges go on the device to look at first.
                "device": belongs.get(f.src or f.dst), "peer": belongs.get(f.dst if f.src else None),
                "first": round(max(0, f.first - self.first_time), 1),
                "last": round(max(0, f.last - self.first_time), 1)})
        found.sort(key=lambda f: (f["level"] != HIGH, -f["last"]))
        return found

    # The packet list

    def rows(self, words="", device="", peer="", after=0, before=0, limit=300, way=""):
        """The newest matching packets, oldest first, and whether some were left out.

        way is "received" or "sent", to leave out what the device does the other way.
        """
        with self.lock:
            matches = self._matcher(words, device, peer, way)
            found, more = [], False
            for p in reversed(self.packets):
                if p.id <= after:
                    break
                if before and p.id >= before:
                    continue
                if matches(p):
                    if len(found) == limit:
                        more = True
                        break
                    found.append(self._row(p, bool(device)))
            return found[::-1], more

    def _name(self, address):
        """The name to show for an address, as on the map."""
        if address in self.own and self.own_name:
            return self.own_name
        known = self.addresses.get(address)
        # An outside address arrives with the router's MAC, whose name isn't its own.
        if known and known.local and known.mac in self.names:
            return self.names[known.mac][0]
        if address in self.names:
            return self.names[address][0]
        return self.reverse.get(address) or self.looked_up.get(address) or address

    def _row(self, p, inspect=False):
        """One line of the list. inspect adds what it carries, which takes longer to find out."""
        full = Packet(p.time, p.link, p.length, p.data, detail=True) if inspect else p
        src_mac, dst_mac = p.macs
        return {
            "vlan": p.vlan, "src_mac": src_mac, "dst_mac": dst_mac, "payload": full.payload,
            "id": p.id, "time": round(p.time - self.first_time, 6), "length": p.length,
            "src": self._name(p.src), "dst": self._name(p.dst_shown),
            "src_address": p.src, "dst_address": p.dst_shown,
            "proto": p.proto, "group": p.group, "info": p.info}

    def _matcher(self, words, device, peer, way):
        """Build the filter. Every word must match; a "-" in front means it must not."""
        tests = []
        for word in words.lower().split():
            wanted = not (word.startswith("-") and len(word) > 1)
            if not wanted:
                word = word[1:]
            if word.startswith("port:") and word[5:].isdigit():
                port = int(word[5:])
                tests.append((wanted, lambda p, port=port: port in (p.sport, p.dport)))
            elif word.startswith("vlan:") and word[5:].isdigit():
                tests.append((wanted, lambda p, vlan=int(word[5:]): vlan in p.vlans))
            else:
                tests.append((wanted, lambda p, word=word: self._contains(p, word)))
        mine = theirs = None
        if device:
            belongs, _ = self._devices()
            mine = {text for text, key in belongs.items() if key == device}
            if peer:
                theirs = {text for text, key in belongs.items() if key == peer}

        def matches(p):
            if theirs is not None:
                if not (p.src in mine and p.dst in theirs or p.src in theirs and p.dst in mine):
                    return False
            elif mine is not None and not (way != "received" and p.src in mine
                                           or way != "sent" and p.dst in mine):
                return False
            return all(test(p) == wanted for wanted, test in tests)
        return matches

    def _contains(self, p, word):
        if (word in p.proto.lower() or word in p.src or word in p.dst_shown
                or word in p.info.lower()):
            return True
        # Only with a colon, or short words would match by chance.
        if ":" in word and any(mac and word in mac for mac in p.macs):
            return True
        return any(word in self._name(key).lower() for key in (p.src, p.dst_shown))

    def packet(self, number):
        with self.lock:
            index = number - self.packets[0].id if self.packets else -1
            return self.packets[index] if 0 <= index < len(self.packets) else None

    def inspect(self, p):
        """The line of a packet in the list, with everything filled in."""
        with self.lock:
            return self._row(p, True)

    def saved(self):
        with self.lock:
            return [(p.time, p.link, p.length, p.data) for p in self.packets]
