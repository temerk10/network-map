#!/usr/bin/env python3
"""Read packets from a network card and pass them to network_map.py.

This is the only part that needs root, so it is kept small and uses nothing but
Python's standard library. It never sends packets and never writes files.

Commands arrive on standard input, one per line: "start eth0" or "stop".
It exits when standard input closes. Each record on standard output is a header
(kind, time, original length, stored length) followed by the stored bytes.
"""
import json
import os
import select
import signal
import socket
import struct
import sys
import time

HEADER = struct.Struct("<BdII")
PACKET, MESSAGE = 0, 1

ETH_P_ALL = 3
SOL_PACKET = 263
PACKET_ADD_MEMBERSHIP = 1
PACKET_STATISTICS = 6
PACKET_MR_PROMISC = 1
PACKET_OUTGOING = 4
SO_RCVBUFFORCE = 33
MAX_PACKET = 65535

# Kernel hardware types, and the matching link types used in capture files.
ETHERNET, LOOPBACK, NO_HEADER, PPP = 1, 772, 65534, 512
LINK_ETHERNET, LINK_RAW_IP = 1, 101


def send(kind, when, length, data):
    sys.stdout.buffer.write(HEADER.pack(kind, when, length, len(data)) + data)


def message(**fields):
    data = json.dumps(fields).encode()
    send(MESSAGE, time.time(), len(data), data)
    sys.stdout.buffer.flush()


def open_socket(interface):
    index = socket.if_nametoindex(interface)
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    try:
        try:
            sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 16 * 1024 * 1024)
        except OSError:
            pass  # A smaller buffer only means more dropped packets when busy.
        sock.bind((interface, ETH_P_ALL))
        hardware = sock.getsockname()[3]
        if hardware in (ETHERNET, LOOPBACK):
            link = LINK_ETHERNET
        elif hardware in (NO_HEADER, PPP):
            link = LINK_RAW_IP
        else:
            raise OSError("this kind of interface isn't supported")
        # Also show traffic for other machines, if the switch sends it here.
        try:
            sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP,
                            struct.pack("iHH8s", index, PACKET_MR_PROMISC, 0, b""))
        except OSError:
            pass
        sock.setblocking(False)
    except OSError:
        sock.close()
        raise
    return sock, link, hardware == LOOPBACK


def main():
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # Ctrl+C is handled by the parent.
    message(event="ready")
    commands = b""
    sock = None
    loopback = False
    dropped = 0
    next_report = 0.0

    while True:
        ready, _, _ = select.select([0] + ([sock] if sock else []), [], [], 0.5)

        if 0 in ready:
            chunk = os.read(0, 4096)
            if not chunk:
                return
            commands += chunk
            while b"\n" in commands:
                line, commands = commands.split(b"\n", 1)
                words = line.decode("utf-8", "replace").split()
                if sock:
                    sock.close()
                    sock = None
                    message(event="stopped")
                if len(words) == 2 and words[0] == "start":
                    try:
                        sock, link, loopback = open_socket(words[1])
                    except OSError as error:
                        message(event="error", text="Can't capture on {}: {}".format(
                            words[1], error.strerror or error))
                    else:
                        dropped = 0
                        message(event="started", interface=words[1], link=link)
            continue

        if sock and sock in ready:
            try:
                for _ in range(200):
                    data, address = sock.recvfrom(MAX_PACKET)
                    # The loopback card shows every packet twice: going out and coming in.
                    if loopback and address[2] == PACKET_OUTGOING:
                        continue
                    send(PACKET, time.time(), len(data), data)
            except BlockingIOError:
                pass
            except OSError as error:
                sock.close()
                sock = None
                message(event="error", text="The capture stopped: {}".format(
                    error.strerror or error))
            sys.stdout.buffer.flush()

        if sock and time.monotonic() >= next_report:
            next_report = time.monotonic() + 1
            _, lost = struct.unpack("II", sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
            if lost:
                dropped += lost
                message(event="dropped", count=dropped)


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        os._exit(0)
