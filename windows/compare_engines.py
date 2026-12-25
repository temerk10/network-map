#!/usr/bin/env python3
"""Check that the Windows engine (C#) gives the same answers as the Linux one (Python).

It feeds both the traffic from every test in tests/, the sample network, and thousands of
damaged packets, and compares the maps, warnings, packet lists and details.
Usage: python compare_engines.py    (needs the .NET SDK)
"""
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), os.path.join(HERE, "..", "tests")]

import demo
import pcapfile
import test_network_map as tests
from network import Network
from packets import Packet

FILTERS = [["", None, None], ["dns -answer", None, None], ["port:443", None, None],
           ["-port:22 192.168 -", None, None], ["", "self", None],
           ["", demo.DEVICES["web-server"][1], None],
           ["", demo.LAPTOP[1], demo.DEVICES["web-server"][1]]]


def damaged(rng, frames):
    """Mix up bytes and lengths, also as the kinds of link that aren't Ethernet."""
    for data in frames:
        broken = bytearray(data[:rng.randint(0, len(data))] if rng.random() < 0.3 else data)
        for _ in range(rng.randint(0, 6)):
            if broken:
                # Mostly in the headers, where it matters.
                place = rng.randrange(min(len(broken), rng.choice([60, 120, 1500])))
                broken[place] = rng.randrange(256)
        yield rng.choice([1, 1, 1, 1, 0, 101, 113, 276]), bytes(broken)


def collect():
    """Return (packets, own addresses, card speed) for everything to compare."""
    cases = []
    original = tests.warnings

    def keep(timed, own=(), speed=0):
        timed = list(timed)
        cases.append(([(1000 + t, 1, len(d), d) for t, d in timed], list(own), speed))
        return original(timed, own, speed)
    tests.warnings = keep
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(tests.WarningTests)
    if not unittest.TextTestRunner(verbosity=0).run(suite).wasSuccessful():
        sys.exit("The Linux tests fail, so there is nothing to compare with.")

    frames = tests.sample(6000)
    cases.append(([(1000 + i / 50, 1, len(d), d) for i, d in enumerate(frames)],
                  demo.OWN_ADDRESSES, 0))
    cases.append(([(1000 + i / 50, 1, len(d) + 7, d) for i, d in enumerate(frames)], [], 0))
    for seed in range(4):
        broken = damaged(random.Random(seed), frames[:3000])
        cases.append(([(1000 + i / 50, link, len(d), d) for i, (link, d) in enumerate(broken)],
                      demo.OWN_ADDRESSES if seed % 2 else [], 0))
    return cases


def show(path, own, speed):
    network = Network()
    network.reset(own, "me" if own else "", speed)
    with open(path, "rb") as stream:
        for when, link, length, data in pcapfile.read(stream):
            network.add(Packet(when, link, length, data))

    def show_map(m):
        return {
            "devices": [[d["id"], d["kind"], d["mac"], d["gateway"], d["label"], d["note"],
                         d["addresses"], d["names"], d["sent"], d["received"], d["packets"],
                         d["warning"]] for d in sorted(m["devices"], key=lambda d: d["id"])],
            "links": [[i["a"], i["b"], i["via"], i["bytes"], i["packets"], i["group"],
                       [name for name, _ in i["protos"]]]
                      for i in sorted(m["links"], key=lambda i: i["a"] + "|" + i["b"])],
            "hidden": [m["hidden"]["local"], m["hidden"]["remote"]],
            "warnings": [[f["kind"] == "attack", f["level"] == "high", f["title"], f["seen"],
                          f["advice"], f["device"], f["peer"]]
                         for f in sorted(m["findings"], key=lambda f: f["id"])]}

    def show_packet(raw):
        p = Packet(*raw, detail=True)
        return [p.src, p.dst, p.dst_shown, p.src_mac, p.dst_mac, p.sport, p.dport, p.proto,
                p.info, [list(n) for n in p.names], p.size, p.clear_login,
                [[layer["title"], layer["fields"]] for layer in p.layers]]

    rows = []
    for words, device, peer in FILTERS:
        found, more = network.rows(words, device or "", peer or "")
        rows.append({"more": more, "rows": [
            [r["id"], r["length"], r["src"], r["dst"], r["src_address"], r["dst_address"],
             r["proto"], r["group"], r["info"]] for r in found]})
    return {"error": None, "saved": True, "total": network.total, "bytes": network.total_bytes,
            "maps": [show_map(network.map(by_total)) for by_total in (False, True)],
            "rows": rows, "packets": [show_packet(raw) for raw in network.saved()[:3000]]}


def differences(linux, windows, where=""):
    if isinstance(linux, dict) and isinstance(windows, dict):
        for key in linux.keys() | windows.keys():
            yield from differences(linux.get(key), windows.get(key), where + "." + key)
    elif isinstance(linux, list) and isinstance(windows, list) and len(linux) == len(windows):
        for index, pair in enumerate(zip(linux, windows)):
            yield from differences(*pair, where="%s[%d]" % (where, index))
    elif linux != windows:
        yield "%s\n  Linux:   %r\n  Windows: %r" % (where, linux, windows)


def main():
    cases = collect()
    with tempfile.TemporaryDirectory() as folder:
        manifest = []
        for index, (packets, own, speed) in enumerate(cases):
            path = os.path.join(folder, "%d.pcapng" % index)
            with open(path, "wb") as stream:
                pcapfile.write(stream, packets)
            manifest.append({"file": path, "own": own, "speed": speed, "filters": FILTERS})
        listing = os.path.join(folder, "manifest.json")
        with open(listing, "w") as stream:
            json.dump(manifest, stream)
        output = subprocess.run(
            ["dotnet", "run", "-c", "Release", "--project",
             os.path.join(HERE, "NetworkMap.Check"), "--", listing],
            stdout=subprocess.PIPE, check=True).stdout
        windows = json.loads(output.decode("utf-8"))
        linux = [show(case["file"], case["own"], case["speed"]) for case in manifest]
    found = list(differences(json.loads(json.dumps(linux)), windows))
    for text in found[:20]:
        print(text)
    print("%d captures, %d packets, %d differences" % (
        len(cases), sum(len(case[0]) for case in cases), len(found)))
    sys.exit(bool(found))


if __name__ == "__main__":
    main()
