#!/usr/bin/env python3
"""Make the sample recording and the icon that are built into the Windows app.

The sample is the invented network of the Linux version (demo.py), saved as a capture.
Usage: python make_assets.py    (the icon needs Pillow)
"""
import gzip
import io
import itertools
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

import demo
import pcapfile
from PIL import Image, ImageDraw

SECONDS = 180


def sample():
    now, packets = 1767225600.0, []
    for wait, data in demo.traffic(random.Random(7)):
        now += wait
        if now > 1767225600 + SECONDS:
            break
        packets.append((now, 1, len(data), data))
    out = io.BytesIO()
    pcapfile.write(out, packets)
    with open(os.path.join(HERE, "NetworkMap", "Sample.pcapng.gz"), "wb") as stream:
        stream.write(gzip.compress(out.getvalue(), 9, mtime=0))


def icon():
    size = 1024
    image = Image.new("RGBA", (size, size))
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((32, 32, 992, 992), 210, "#1b64be")
    middle, others = (512, 512), [(250, 270), (230, 700), (790, 330), (730, 790)]
    for place in others:
        draw.line((middle, place), "white", 46)
    for (x, y), radius in itertools.chain([(middle, 150)], ((p, 92) for p in others)):
        draw.ellipse((x - radius, y - radius, x + radius, y + radius), "white")
    draw.ellipse((432, 432, 592, 592), "#f47230")
    image.resize((256, 256), Image.LANCZOS).save(
        os.path.join(HERE, "NetworkMap", "NetworkMap.ico"),
        sizes=[(n, n) for n in (16, 24, 32, 48, 64, 256)])


if __name__ == "__main__":
    sample()
    icon()
