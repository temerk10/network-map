"""Read .pcap and .pcapng capture files, and write .pcapng, as Wireshark does."""
import struct

PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9),
}
SECTION, INTERFACE, SIMPLE, ENHANCED = 0x0A0D0D0A, 1, 3, 6
MAX_BLOCK = 16 * 1024 * 1024


class CaptureError(Exception):
    """The file isn't a capture file that can be read."""


def read(stream):
    """Yield (time, link type, original length, bytes) for each packet."""
    magic = stream.read(4)
    if magic in PCAP_MAGIC:
        return _read_pcap(stream, *PCAP_MAGIC[magic])
    if magic == struct.pack("<I", SECTION):
        return _read_pcapng(stream)
    raise CaptureError("This isn't a .pcap or .pcapng capture file.")


def _read_pcap(stream, order, ticks):
    header = stream.read(20)
    if len(header) < 20:
        raise CaptureError("The capture file is cut short.")
    link = struct.unpack(order + "HHiIII", header)[5] & 0xFFFF
    record = struct.Struct(order + "IIII")
    while True:
        header = stream.read(16)
        if len(header) < 16:
            return
        seconds, fraction, stored, length = record.unpack(header)
        if stored > MAX_BLOCK:
            raise CaptureError("The capture file is damaged.")
        data = stream.read(stored)
        if len(data) < stored:
            return  # Cut off in the middle of the last packet.
        yield seconds + fraction / ticks, link, length, data


def _read_pcapng(stream):
    order = "<"
    interfaces = []
    kind_bytes = struct.pack("<I", SECTION)  # Already read by read().
    while len(kind_bytes) == 4:
        size_bytes = stream.read(4)
        if len(size_bytes) < 4:
            return
        kind = struct.unpack(order + "I", kind_bytes)[0]
        start = b""
        if kind == SECTION:  # Reads the same in both byte orders.
            start = stream.read(4)
            order = "<" if start == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        size = struct.unpack(order + "I", size_bytes)[0]
        if size < 12 + len(start) or size > MAX_BLOCK or size % 4:
            raise CaptureError("The capture file is damaged.")
        rest = stream.read(size - 8 - len(start))
        if len(rest) < size - 8 - len(start):
            return
        body = rest[:-4]

        if kind == INTERFACE and len(body) >= 8:
            link, _, snap = struct.unpack_from(order + "HHI", body)
            interfaces.append((link, snap, *_time_options(body[8:], order)))
        elif kind == ENHANCED and len(body) >= 20:
            number, high, low, stored, length = struct.unpack_from(order + "IIIII", body)
            if number < len(interfaces):
                link, _, ticks, offset = interfaces[number]
                yield ((high << 32) + low) / ticks + offset, link, length, body[20:20 + stored]
        elif kind == SIMPLE and len(body) >= 4 and interfaces:
            length = struct.unpack_from(order + "I", body)[0]
            link, snap = interfaces[0][:2]
            yield 0.0, link, length, body[4:4 + min(length, snap or length)]
        kind_bytes = stream.read(4)


def _time_options(options, order):
    ticks, offset = 1e6, 0
    while len(options) >= 4:
        code, size = struct.unpack_from(order + "HH", options)
        value = options[4:4 + size]
        if code == 0:
            break
        if code == 9 and size == 1:
            ticks = float(2 ** (value[0] & 0x7F) if value[0] & 0x80 else 10 ** value[0])
        elif code == 14 and len(value) == 8:
            offset = struct.unpack(order + "q", value)[0]
        options = options[4 + size + -size % 4:]
    return ticks, offset


def write(stream, packets):
    """Write (time, link type, original length, bytes) tuples as .pcapng."""
    def block(kind, body):
        body += b"\0" * (-len(body) % 4)
        size = struct.pack("<I", len(body) + 12)
        stream.write(struct.pack("<I", kind) + size + body + size)

    block(SECTION, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    interfaces = {}
    for when, link, length, data in packets:
        if link not in interfaces:
            interfaces[link] = len(interfaces)
            block(INTERFACE, struct.pack("<HHI", link, 0, 0))
        ticks = max(0, int(round(when * 1e6)))
        block(ENHANCED, struct.pack("<IIIII", interfaces[link], ticks >> 32,
                                    ticks & 0xFFFFFFFF, len(data), length) + data)
