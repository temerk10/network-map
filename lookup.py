"""Ask the DNS server for the names of outside addresses that the traffic doesn't name.

This is the only thing that sends anything to the network. It asks the same DNS server as
every other program here, one time for each address that is on the map.
"""
import queue
import socket
import threading
import time

from packets import clean

WORKERS = 4
TRY_AGAIN = 600.0       # Seconds until an address without a name is asked for again.
MAX_KEPT = 5000


def ask(address):
    """Return the registered name of an address, or "" if it has none."""
    try:
        name = socket.gethostbyaddr(address)[0]
    except (OSError, UnicodeError):
        return ""
    name = clean(name).rstrip(".")
    return "" if name == address else name[:253]


class Lookup:
    def __init__(self, network, on=True, ask=ask):
        self.network, self.on, self.ask = network, on, ask
        self.known = {}             # address -> (name, when), also while it is being asked.
        self.waiting = queue.Queue()
        self.started = False

    def switch(self, on):
        """Turning it off also takes the names it found off the map."""
        self.on = on
        if not on:
            self.network.looked_up = {}

    def name(self, devices):
        """Look up the outside devices on the map that have no name yet."""
        if not self.on:
            return
        now = time.monotonic()
        for device in devices:
            if device["kind"] != "remote" or device["names"]:
                continue
            for address in device["addresses"]:
                name, when = self.known.get(address, (None, 0))
                if name:
                    self.network.looked_up[address] = name
                elif name is None or now - when > TRY_AGAIN:
                    if len(self.known) >= MAX_KEPT:
                        self.known.clear()
                    self.known[address] = "", now
                    self.waiting.put(address)
                    self._start()

    def _start(self):
        if not self.started:
            self.started = True
            for _ in range(WORKERS):
                threading.Thread(target=self._work, daemon=True).start()

    def _work(self):
        while True:
            address = self.waiting.get()
            if not self.on:
                self.known.pop(address, None)
                continue
            name = self.ask(address)
            self.known[address] = name, time.monotonic()
            if name and self.on:
                self.network.looked_up[address] = name
