#!/usr/bin/env python3
"""Measure SOCKS UDP over the computer-to-router network against a private echo service."""
import argparse
from collections import deque
import json
import select
import socket
import struct
import time


def read_exact(sock, size):
    result = bytearray()
    while len(result) < size:
        part = sock.recv(size - len(result))
        if not part:
            raise RuntimeError("SOCKS connection closed")
        result.extend(part)
    return bytes(result)


def associate(host, port, user, password):
    control = socket.create_connection((host, port), timeout=3)
    control.sendall(b"\x05\x01\x02" if user else b"\x05\x01\x00")
    assert read_exact(control, 2) == (b"\x05\x02" if user else b"\x05\x00")
    if user:
        u, p = user.encode(), password.encode()
        control.sendall(bytes((1, len(u))) + u + bytes((len(p),)) + p)
        assert read_exact(control, 2) == b"\x01\x00"
    control.sendall(b"\x05\x03\x00\x01" + b"\x00" * 6)
    response = read_exact(control, 4)
    assert response[:3] == b"\x05\x00\x00"
    family = {1: socket.AF_INET, 4: socket.AF_INET6}[response[3]]
    address = socket.inet_ntop(family, read_exact(control, 4 if family == socket.AF_INET else 16))
    relay_port = struct.unpack("!H", read_exact(control, 2))[0]
    udp = socket.socket(family, socket.SOCK_DGRAM)
    for option in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        udp.setsockopt(socket.SOL_SOCKET, option, 4 * 1024 * 1024)
    if control.family == family:
        udp.bind((control.getsockname()[0], 0))
    if address in ("0.0.0.0", "::"):
        address = control.getpeername()[0]
    udp.connect((address, relay_port))
    return control, udp


def benchmark(args):
    if args.direct:
        control = None
        udp = socket.socket(socket.AF_INET6 if ":" in args.host else socket.AF_INET, socket.SOCK_DGRAM)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
        udp.connect((args.host, args.port))
        header = b""
    else:
        control, udp = associate(args.host, args.port, args.user, args.password)
        header = b"\x00\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", args.echo_port)
    offset = len(header)
    tail = b"\x5a" * (args.payload - 8)
    packet = bytearray(header + b"\x00" * 8 + tail)
    udp.settimeout(2)
    warmup = time.monotonic()
    udp.send(header + b"\xff" * 8 + tail)
    assert udp.recv(65536) == header + b"\xff" * 8 + tail
    rtt_ms = 1000 * (time.monotonic() - warmup)
    udp.setblocking(False)
    sent = received = bad = 0
    seen = set()
    pending = {}
    order = deque()
    expired = 0
    cpu_start = time.process_time()
    start = time.monotonic()
    deadline = start + args.seconds
    rate = args.rate_mbps * 1e6 / (8 * args.payload)
    while time.monotonic() < deadline:
        now = time.monotonic()
        while order:
            sequence, when = order[0]
            if sequence not in pending:
                order.popleft()
            elif now - when >= 0.1:
                del pending[sequence]
                order.popleft()
                expired += 1
            else:
                break
        budget = min(8, max(0, int((now-start)*rate)-sent)) if rate else args.window-len(pending)
        for _ in range(budget):
            struct.pack_into("!Q", packet, offset, sent)
            try:
                udp.send(packet)
            except BlockingIOError:
                break
            if not rate:
                pending[sent] = now
                order.append((sent, now))
            sent += 1
        wait = max(0, min(0.02, start+(sent+1)/rate-time.monotonic())) if rate else 0.02
        if not select.select([udp], [], [], wait)[0]:
            continue
        while True:
            try:
                response = udp.recv(65536)
            except BlockingIOError:
                break
            if len(response) != len(packet) or response[:offset] != header or response[offset+8:] != tail:
                bad += 1
                continue
            sequence = struct.unpack_from("!Q", response, offset)[0]
            if sequence >= sent or sequence in seen:
                bad += 1
                continue
            seen.add(sequence)
            pending.pop(sequence, None)
            received += 1
    elapsed = time.monotonic() - start
    cpu_percent = 100 * (time.process_time() - cpu_start) / elapsed
    # Separately account for packets still in flight at the throughput deadline.
    drain = time.monotonic() + 0.2
    while time.monotonic() < drain and len(seen) < sent:
        if not select.select([udp], [], [], 0.02)[0]:
            continue
        response = udp.recv(65536)
        if len(response) == len(packet) and response[:offset] == header and response[offset+8:] == tail:
            sequence = struct.unpack_from("!Q", response, offset)[0]
            if sequence < sent:
                seen.add(sequence)
    print(json.dumps(dict(mode="direct" if args.direct else "socks", payload=args.payload,
                          window=args.window, seconds=round(elapsed, 3),
                          sent=sent, received=received, bad=bad, lost_after_drain=sent-len(seen),
                          expired=expired,
                          offered_mbps=round(8*args.payload*sent/elapsed/1e6, 2),
                          warmup_rtt_ms=round(rtt_ms, 2), client_cpu_percent=round(cpu_percent, 1),
                          pps=round(received/elapsed), mbps=round(8*args.payload*received/elapsed/1e6, 2))))
    udp.close()
    if control:
        control.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("host")
    parser.add_argument("port", type=int)
    parser.add_argument("--user", default="test-user")
    parser.add_argument("--password", default="test-password")
    parser.add_argument("--echo-port", type=int, default=41100)
    parser.add_argument("--payload", type=int, default=1200)
    parser.add_argument("--window", type=int, default=64)
    parser.add_argument("--seconds", type=float, default=3)
    parser.add_argument("--direct", action="store_true")
    parser.add_argument("--rate-mbps", type=float, default=0, help="paced load, independent of echoes")
    args = parser.parse_args()
    if args.payload < 8 or args.payload > 65000 or args.window < 1 or args.seconds <= 0 or args.rate_mbps < 0:
        parser.error("invalid payload, window or duration")
    benchmark(args)
