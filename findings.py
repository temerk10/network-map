"""Watch the traffic for signs of an attack or of a bottleneck.

Each check looks for a pattern that usually means trouble, and says what was seen.
None of them is proof: a backup or an inventory tool can look like an attack. The
limits below are chosen to stay quiet on a normal small network.

Times come from the packets, so saved captures are checked in the same way.
"""
import statistics
from collections import Counter, OrderedDict, deque

from packets import EVERYONE

MINUTE = 60.0

# Possible attacks
SCAN_PORTS = 15                 # Ports tried on one device in a minute without an answer.
SWEEP_DEVICES = 30              # Devices one computer tries to reach in a minute.
LOGIN_TRIES = 12                # New connections to one login service in a minute.
FLOOD_SECONDS, FLOOD_OPENINGS = 5.0, 500    # Connections opened but not completed.
ODD_NAME_LENGTH, ODD_NAMES = 50, 30         # Long, ever-changing names looked up in a minute.

# Bottlenecks
RESENT_SECONDS, RESENT_LEAST, RESENT_SHARE = 30.0, 15, 0.03
FULL_BUFFER_TIMES = 5           # Times in 30 seconds a device says it can't take more.
SLOW_SECONDS, SLOW_LEAST = 0.3, 5           # The middle answer time, over this many answers.
NO_ANSWER_TRIES = 6             # Repeated tries in a minute with no answer at all.
LINK_SHARE, LINK_SECONDS = 0.8, 5           # How full the card is, for this long.
STORM_PACKETS, STORM_SECONDS = 500, 3       # Broadcast packets a second, for this long.

LOGIN_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "Remote Desktop", 5900: "VNC"}
SWEEP_PORTS = set(LOGIN_PORTS) | {445}      # Rarely used toward many outside addresses.

FIN, SYN, RST, ACK = 1, 2, 4, 16
MAX_TRACKED = 20000             # So a flood can't use up the memory.
MAX_FINDINGS = 200

ATTACK, BOTTLENECK = "attack", "bottleneck"
HIGH, MEDIUM = "high", "medium"

ADVICE = {
    "scan": "Find out who uses {src}. If it isn't a security or inventory tool you know, "
            "disconnect it and check it for malware.",
    "sweep": "Monitoring and inventory tools do this too. If {src} doesn't run one, "
             "disconnect it and check it for malware.",
    "login": "Look at the login log on {dst} for failed passwords. If they aren't yours, "
             "block {src}, allow only key logins, and consider fail2ban. Scripts that "
             "connect again and again look the same.",
    "flood": "Turn on SYN cookies on {dst} (net.ipv4.tcp_syncookies=1) and limit new "
             "connections in the firewall. A flood from outside is best stopped by your "
             "internet provider.",
    "arp": "Look both cards up on your switch or router to see which one is wrong. A "
           "failover pair or a replaced network card can also cause this.",
    "dhcp": "If you don't run two on purpose, find the extra one. It is often a home "
            "router plugged in by mistake, but it can redirect everyone's traffic.",
    "clear": "Anyone who can see this traffic can read the password. Use SSH, SFTP or "
             "HTTPS instead, and change passwords that were sent this way.",
    "names": "Data can be smuggled out inside name lookups. Check which program on {src} "
             "looks these up. Some antivirus and tracking services also do this.",
    "resent": "Packets are getting lost on the way. Check the cable, the switch port for "
              "errors, or the Wi-Fi signal, and whether a link in between is full.",
    "buffer": "{src} receives faster than its program can read. Check its processor, "
              "memory and disk, for example with top and iostat.",
    "slow": "Compare with ping. If ping is slow too, the network path is the problem. If "
            "not, {dst} is probably overloaded.",
    "slow-dns": "Slow name lookups make everything feel slow. Try another DNS server, or "
                "check how busy {dst} is.",
    "silent": "Check that the service is running on {dst} and that a firewall isn't "
              "dropping the traffic.",
    "full": "The network card is close to its limit. Move large copies to a quieter time, "
            "limit their speed, or use a faster link.",
    "storm": "This often means a loop: two switches joined by two cables. Unplug recent "
             "changes, and turn on spanning tree on the switches.",
}


class Finding:
    __slots__ = ("key", "rule", "kind", "level", "title", "seen", "src", "dst", "first",
                 "last", "extra")


class Recent:
    """Remembers items for a while, such as the ports tried in the last minute."""

    __slots__ = ("items", "seconds")

    def __init__(self, seconds=MINUTE):
        self.items = deque(maxlen=2000)
        self.seconds = seconds

    def add(self, now, item=None):
        self.items.append((now, item))
        self.trim(now)

    def trim(self, now):
        while self.items and self.items[0][0] < now - self.seconds:
            self.items.popleft()

    def count(self, now):
        self.trim(now)
        return len(self.items)

    def distinct(self, now):
        self.trim(now)
        return {item for _, item in self.items}


class Store(OrderedDict):
    """A dictionary that drops its oldest entries when it gets too big."""

    def __init__(self, make):
        super().__init__()
        self.make = make

    def __missing__(self, key):
        if len(self) >= MAX_TRACKED:
            self.popitem(last=False)
        value = self[key] = self.make()
        return value


class Flow:
    """One direction of one TCP connection."""

    __slots__ = ("opened", "tries", "answered", "completed", "next", "passed")

    def __init__(self):
        self.opened = None
        self.tries = 0
        self.answered = self.completed = False
        self.next = None        # The sequence number expected next.
        self.passed = deque(maxlen=32)      # (sequence number reached, time)


class Share:
    """Counts packets and how many were sent again, over a stretch of time."""

    __slots__ = ("start", "data", "resent")

    def __init__(self):
        self.start = self.data = self.resent = 0


class Watcher:
    def __init__(self, own=(), speed=0):
        """speed is that of the network card in bits a second, or 0 if not known."""
        self.own, self.speed = set(own), speed
        self.findings = OrderedDict()
        self.flows = Store(Flow)
        self.tried = Store(Recent)          # (source, target) -> ports
        self.accepted = Store(Recent)       # (source, target) -> ports that answered
        self.reached = Store(Recent)        # (source, port or "ARP") -> devices
        self.logins = Store(Recent)         # (source, target, port)
        self.openings = Store(lambda: Recent(FLOOD_SECONDS))    # (target, port)
        self.completions = Store(lambda: Recent(FLOOD_SECONDS))
        self.unanswered = Store(Recent)     # (target, port) -> sources
        self.answers = Store(lambda: deque(maxlen=20))
        self.lookups = Store(lambda: None)  # DNS questions waiting for an answer
        self.odd_names = Store(Recent)
        self.shares = Store(Share)
        self.full_buffers = Store(lambda: Recent(RESENT_SECONDS))
        self.claims = Store(dict)           # address -> {MAC: time}
        self.changes = Store(lambda: 0)
        self.dhcp_servers = {}
        self.second = None
        self._new_second()
        self.busy_seconds = self.storm_seconds = 0

    def _new_second(self):
        self.sent = self.received = self.broadcasts = 0
        self.senders, self.shouters = Counter(), Counter()

    def report(self, rule, kind, level, now, title, seen, src=None, dst=None, extra=None):
        """Add a warning, or bring the same one up to date. {src} and {dst} become names."""
        key = (rule, src, dst, extra)
        finding = self.findings.get(key)
        if finding is None:
            if len(self.findings) >= MAX_FINDINGS:
                return
            finding = self.findings[key] = Finding()
            finding.key, finding.rule, finding.kind = key, rule, kind
            finding.src, finding.dst, finding.extra = src, dst, extra
            finding.first, finding.level = now, level
        if level == HIGH:
            finding.level = HIGH
        finding.title, finding.seen, finding.last = title, seen, now

    def add(self, p):
        if not p.src or not p.dst:
            return
        self._pace(p)
        if p.flags is not None:
            self._tcp(p)
        elif p.is_arp:
            self._arp(p)
        elif p.dns:
            self._dns(p)
        elif p.dhcp_server:
            self._dhcp(p)
        if p.clear_login:
            # With Telnet it is the server that shows a password is coming.
            who, where = (p.dst, p.src) if p.clear_login == "Telnet" else (p.src, p.dst)
            self.report("clear", ATTACK, MEDIUM, p.time, "Password sent without encryption",
                        "{src} logged in to {dst} over " + p.clear_login
                        + ", which doesn't hide the password.", who, where, p.clear_login)

    # TCP: scans, floods, password guessing, loss and slow answers

    def _tcp(self, p):
        now, flags = p.time, p.flags
        here = (p.src, p.sport, p.dst, p.dport)
        back = (p.dst, p.dport, p.src, p.sport)
        if flags & SYN and not flags & ACK:
            self._opening(p, here)
        elif flags & SYN:
            self.flows[here].__init__()  # The same ports may have been used before.
            opening = self.flows.get(back)
            if opening and opening.opened is not None and not opening.answered:
                opening.answered = True
                self.accepted[p.dst, p.src].add(now, p.sport)
                if opening.tries == 1:  # Otherwise it isn't clear which try was answered.
                    self._answer_time(p, now - opening.opened, "slow", p.dport)
        elif flags & RST:
            opening = self.flows.get(back)
            if opening:
                opening.answered = True
        else:
            opening = self.flows.get(here)
            if opening and opening.answered and not opening.completed:
                opening.completed = True
                self.completions[p.dst, p.dport].add(now)
            if p.window == 0 and not flags & FIN:
                full = self.full_buffers[p.src, p.dst]
                full.add(now)
                if full.count(now) >= FULL_BUFFER_TIMES:
                    self.report("buffer", BOTTLENECK, MEDIUM, now, "{src} can't keep up",
                                "It told {dst} to stop sending %d times in 30 seconds, "
                                "because its buffer was full." % full.count(now),
                                p.src, p.dst)
        if p.size > 1:  # A single byte is a keep-alive, which repeats on purpose.
            self._loss(p, here)

    def _opening(self, p, here):
        now = p.time
        flow = self.flows.get(here)
        if flow and flow.opened is not None and not flow.answered and flow.tries:
            flow.tries += 1
            silent = self.unanswered[p.dst, p.dport]
            silent.add(now, p.src)
            if silent.count(now) >= NO_ANSWER_TRIES and not self.completions[
                    p.dst, p.dport].items:
                self.report("silent", BOTTLENECK, MEDIUM, now,
                            "{dst} isn't answering on port %d" % p.dport,
                            "Connections were tried again %d times in a minute without any "
                            "answer." % silent.count(now), p.src, p.dst, p.dport)
            return
        flow = self.flows[here]
        flow.__init__()
        flow.opened, flow.tries = now, 1

        ports = self.tried[p.src, p.dst]
        ports.add(now, p.dport)
        if len(ports.items) >= SCAN_PORTS:
            tried = ports.distinct(now)
            closed = tried - self.accepted[p.src, p.dst].distinct(now)
            if len(closed) >= SCAN_PORTS:
                self.report("scan", ATTACK, HIGH, now, "Port scan of {dst}",
                            "{src} tried %d different ports on {dst} in a minute, as someone "
                            "does when looking for a way in." % len(tried), p.src, p.dst)

        if p.dst_local or p.dport in SWEEP_PORTS:
            self._reach(p, p.dport, p.dst)

        if p.dport in LOGIN_PORTS:
            tries = self.logins[here[0], p.dst, p.dport]
            tries.add(now)
            if tries.count(now) >= LOGIN_TRIES:
                self.report("login", ATTACK, HIGH, now, "Possible password guessing on {dst}",
                            "{src} opened %d %s connections in a minute." % (
                                tries.count(now), LOGIN_PORTS[p.dport]),
                            p.src, p.dst, p.dport)

        openings = self.openings[p.dst, p.dport]
        openings.add(now, p.src)
        if len(openings.items) >= FLOOD_OPENINGS and openings.count(now) >= FLOOD_OPENINGS:
            done = self.completions[p.dst, p.dport].count(now)
            if done < openings.count(now) * 0.2:
                sources = openings.distinct(now)
                self.report("flood", ATTACK, HIGH, now, "Connection flood against {dst}",
                            "At least %d connections to port %d were opened in 5 seconds from "
                            "%d address%s, and few were completed." % (
                                openings.count(now), p.dport, len(sources),
                                "" if len(sources) == 1 else "es"),
                            next(iter(sources)) if len(sources) == 1 else None, p.dst, p.dport)

    def _reach(self, p, how, target):
        devices = self.reached[p.src, how]
        devices.add(p.time, target)
        if len(devices.items) < SWEEP_DEVICES:
            return
        number = len(devices.distinct(p.time))
        if number >= SWEEP_DEVICES:
            by = "with ARP" if how == "ARP" else "on port %d" % how
            self.report("sweep", ATTACK, MEDIUM, p.time, "{src} is looking for devices",
                        "It tried to reach %d addresses %s in a minute." % (number, by),
                        p.src, None, how)

    def _loss(self, p, here):
        now = p.time
        flow = self.flows[here]
        end = (p.seq + p.size) & 0xFFFFFFFF
        share = self.shares[(p.src, p.dst) if p.src < p.dst else (p.dst, p.src)]
        if now - share.start > RESENT_SECONDS:
            share.start, share.data, share.resent = now, 0, 0
        share.data += 1
        ahead = 1 if flow.next is None else (end - flow.next) & 0xFFFFFFFF
        if 0 < ahead < 1 << 31:
            flow.next = end
            flow.passed.append((end, now))
        elif self._sent_again(flow, end, now):
            share.resent += 1
            if share.resent >= RESENT_LEAST and share.resent >= share.data * RESENT_SHARE:
                part = 100.0 * share.resent / share.data
                self.report("resent", BOTTLENECK, HIGH if part >= 10 else MEDIUM, now,
                            "Packets lost between {src} and {dst}",
                            "%d of %d data packets (%.0f%%) had to be sent again." % (
                                share.resent, share.data, part), *sorted((p.src, p.dst)))

    @staticmethod
    def _sent_again(flow, end, now):
        """Tell data that was sent again from data that only arrived out of order.

        Like TCP itself, take it as lost once three later packets went by. A copy that
        turns up almost at once is reordering, or the capture seeing a packet twice.
        """
        later, since = 0, now
        for reached, when in reversed(flow.passed):
            if (reached - end) & 0xFFFFFFFF >= 1 << 31:
                break
            later, since = later + 1, when
        return later > 3 or now - since > 0.003

    def _answer_time(self, p, seconds, rule, port):
        """p is the answer, so its sender is the slow one."""
        times = self.answers[rule, p.src]
        times.append(seconds)
        middle = statistics.median(times)
        if seconds > SLOW_SECONDS and len(times) >= SLOW_LEAST and middle > SLOW_SECONDS:
            what = "name lookup" if rule == "slow-dns" else "new connection"
            self.report(rule, BOTTLENECK, MEDIUM, p.time, "{dst} is slow to answer",
                        "It took %d ms to answer a typical %s." % (middle * 1000, what),
                        None, p.src)

    # Other protocols

    def _arp(self, p):
        if p.arp_target and p.arp_request and p.arp_target != p.src:
            self._reach(p, "ARP", p.arp_target)
        # An address is only claimed by someone who has one. Shared failover cards are normal.
        if ":" in p.src or not p.src_mac or p.src_mac.startswith("00:00:5e:00:0"):
            return
        claims = self.claims[p.src]
        others = [m for m, when in claims.items()
                  if m != p.src_mac and p.time - when < 5 * MINUTE]
        newest = max(claims, key=claims.get) if claims else p.src_mac
        claims[p.src_mac] = p.time
        if len(claims) > 10:
            del claims[min(claims, key=claims.get)]
        if others and newest != p.src_mac:
            self.changes[p.src] += 1
        if others and self.changes[p.src]:
            fighting = self.changes[p.src] > 1
            self.report("arp", ATTACK, HIGH if fighting else MEDIUM, p.time,
                        "Two cards claim the address of {src}" if fighting
                        else "The address of {src} moved to another card",
                        "%s was used by %s. Someone who takes over an address can read or "
                        "change its traffic." % (p.src, " and ".join(
                            sorted(others[:2] + [p.src_mac]))), p.src)

    def _dns(self, p):
        number, reply, name = p.dns
        if name.lower().endswith(".arpa"):
            return  # Address lookups, also our own, are often slow without being a problem.
        if reply:
            asked = self.lookups.pop((p.dst, p.dport, p.src, number), None)
            if asked is not None:
                self._answer_time(p, p.time - asked, "slow-dns", 53)
            return
        key = (p.src, p.sport, p.dst, number)
        if self.lookups.get(key) is None:
            self.lookups[key]           # Makes room when there are too many.
            self.lookups[key] = p.time
        if len(name) >= ODD_NAME_LENGTH:
            domain = ".".join(name.lower().split(".")[-2:])
            odd = self.odd_names[p.src, domain]
            odd.add(p.time, name)
            if len(odd.items) >= ODD_NAMES and len(odd.distinct(p.time)) >= ODD_NAMES:
                self.report("names", ATTACK, MEDIUM, p.time, "Odd name lookups by {src}",
                            "It looked up %d long, different names in a minute, all under "
                            "the same domain." % len(odd.distinct(p.time)),
                            p.src, None, domain)

    def _dhcp(self, p):
        self.dhcp_servers[p.src] = p.time
        servers = [s for s, when in self.dhcp_servers.items() if p.time - when < 3600]
        if len(self.dhcp_servers) > 50:
            del self.dhcp_servers[min(self.dhcp_servers, key=self.dhcp_servers.get)]
        if len(servers) > 1:
            self.report("dhcp", ATTACK, MEDIUM, p.time, "More than one DHCP server",
                        "Devices are being given addresses by " + " and ".join(
                            sorted(servers)[:4]) + ".", None, None)

    # Speed: a full card, or a broadcast storm

    def _pace(self, p):
        second = int(p.time)
        if self.second is None or second > self.second:
            if self.second is not None:
                self._end_second(second == self.second + 1)
            self.second = second
            self._new_second()
        if p.src in self.own:
            self.sent += p.length
        else:
            self.received += p.length
        if self.speed:
            self.senders[p.src, p.dst] += p.length
        if p.dst == EVERYONE:
            self.broadcasts += 1
            self.shouters[p.src] += 1

    def _end_second(self, unbroken):
        busiest = max(self.sent, self.received) * 8
        full = self.speed and busiest >= self.speed * LINK_SHARE
        self.busy_seconds = self.busy_seconds + 1 if full else 0
        if self.busy_seconds >= LINK_SECONDS:
            (src, dst), amount = self.senders.most_common(1)[0]
            self.report("full", BOTTLENECK, HIGH, self.second, "The network card is full",
                        "It is using %d%% of its speed. The biggest part, %d%%, goes from "
                        "{src} to {dst}." % (min(100, 100 * busiest // self.speed),
                                             100 * amount // (self.sent + self.received)),
                        src, dst)
        storm = self.broadcasts >= STORM_PACKETS
        self.storm_seconds = self.storm_seconds + 1 if storm else 0
        if self.storm_seconds >= STORM_SECONDS:
            src, _ = self.shouters.most_common(1)[0]
            self.report("storm", BOTTLENECK, HIGH, self.second, "Broadcast storm",
                        "%d packets a second are being sent to everyone, most of them by "
                        "{src}." % self.broadcasts, src)
        if not unbroken:
            self.busy_seconds = self.storm_seconds = 0
