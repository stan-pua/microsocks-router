#!/usr/bin/env python3
import contextlib
import ipaddress
import os
from pathlib import Path
import shlex
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest


PROGRAM = str(Path(sys.argv.pop(1) if __name__ == "__main__" and len(sys.argv) > 1 else "./microsocks").resolve())
RUNNER = shlex.split(os.environ.get("MICROSOCKS_RUNNER", ""))


def receive(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError("unexpected end of SOCKS message")
        data.extend(part)
    return bytes(data)


def address(host, port, domain=False):
    if domain:
        name = host.encode()
        return b"\x03" + bytes([len(name)]) + name + struct.pack("!H", port)
    ip = ipaddress.ip_address(host)
    return bytes([1 if ip.version == 4 else 4]) + ip.packed + struct.pack("!H", port)


def unpack_address(data):
    atyp = data[0]
    if atyp == 1:
        size, family = 4, socket.AF_INET
    elif atyp == 4:
        size, family = 16, socket.AF_INET6
    else:
        raise AssertionError(f"unexpected reply address type: {atyp}")
    host = socket.inet_ntop(family, data[1:1 + size])
    port = struct.unpack("!H", data[1 + size:3 + size])[0]
    return (host, port), 3 + size


def reply(control):
    head = receive(control, 4)
    if head[0] != 5 or head[2] != 0:
        raise AssertionError(f"bad SOCKS reply: {head!r}")
    tail = receive(control, 6 if head[3] == 1 else 18)
    endpoint, _ = unpack_address(head[3:] + tail)
    return head[1], endpoint


class Proxy:
    def __init__(self, *options, host="127.0.0.1"):
        self.host = host
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as probe:
            probe.bind((host, 0))
            self.port = probe.getsockname()[1]
        self.process = subprocess.Popen(
            RUNNER + [PROGRAM, "-q", "-i", host, "-p", str(self.port), *options],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(self.process.communicate()[1].decode())
            try:
                with socket.create_connection((host, self.port), timeout=0.1):
                    return
            except OSError:
                time.sleep(0.01)
        self.close()
        raise RuntimeError("proxy did not start")

    def close(self):
        self.process.terminate()
        try:
            _, errors = self.process.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            self.process.kill()
            _, errors = self.process.communicate()
        if self.process.returncode not in (0, -15):
            raise AssertionError(f"proxy exited with {self.process.returncode}: {errors.decode()}")

    def connect(self, credentials=None, fragmented=False):
        control = socket.create_connection((self.host, self.port), timeout=2)
        try:
            greeting = b"\x05\x01" + (b"\x02" if credentials else b"\x00")
            self.send(control, greeting, fragmented)
            expected = b"\x05\x02" if credentials else b"\x05\x00"
            if receive(control, 2) != expected:
                raise PermissionError("authentication method rejected")
            if credentials:
                user, password = (part.encode() for part in credentials)
                auth = b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password
                self.send(control, auth, fragmented)
                if receive(control, 2) != b"\x01\x00":
                    raise PermissionError("credentials rejected")
            return control
        except BaseException:
            control.close()
            raise

    @staticmethod
    def send(control, data, fragmented=False):
        if fragmented:
            for byte in data:
                control.sendall(bytes([byte]))
                time.sleep(0.001)
        else:
            control.sendall(data)

    def associate(self, credentials=None, source_port=0, request_host="0.0.0.0", fragmented=False):
        control = self.connect(credentials, fragmented)
        try:
            request = b"\x05\x03\x00" + address(request_host, source_port)
            self.send(control, request, fragmented)
            status, relay = reply(control)
            if status:
                raise AssertionError(f"UDP association failed: {status}")
            return control, relay
        except BaseException:
            control.close()
            raise


class Echo:
    def __init__(self, host="127.0.0.1", tcp=False):
        self.tcp = tcp
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.sock = socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
        self.sock.bind((host, 0))
        self.endpoint = self.sock.getsockname()[:2]
        if tcp:
            self.sock.listen()
        self.sock.settimeout(0.1)
        self.stop = threading.Event()
        self.sources = []
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while not self.stop.is_set():
            try:
                if self.tcp:
                    connection, peer = self.sock.accept()
                    connection.settimeout(0.1)
                    with connection:
                        while not self.stop.is_set():
                            try:
                                data = connection.recv(65536)
                            except socket.timeout:
                                continue
                            if not data:
                                break
                            connection.sendall(data)
                else:
                    data, peer = self.sock.recvfrom(65536)
                    self.sources.append(peer)
                    self.sock.sendto(data, peer)
            except socket.timeout:
                continue
            except OSError:
                break

    def close(self):
        self.stop.set()
        self.thread.join(timeout=1)
        self.sock.close()


def udp_client(host="127.0.0.1"):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.bind((host, 0))
    sock.settimeout(0.25)
    return sock


class Mihomo(Proxy):
    def __init__(self, upstream, credentials=("test-user", "test-password")):
        username, password = credentials
        self.host = "127.0.0.1"
        with socket.socket() as probe:
            probe.bind((self.host, 0))
            self.port = probe.getsockname()[1]
        self.directory = tempfile.TemporaryDirectory(prefix="microsocks-mihomo-")
        config = Path(self.directory.name) / "config.yaml"
        config.write_text(
            f"socks-port: {self.port}\n"
            "bind-address: 127.0.0.1\nallow-lan: false\nmode: rule\n"
            "log-level: silent\nipv6: true\n"
            "proxies:\n  - name: router\n    type: socks5\n"
            f"    server: {upstream.host}\n    port: {upstream.port}\n"
            f"    username: {username}\n    password: {password}\n    udp: true\n"
            "rules:\n  - MATCH,router\n"
        )
        self.process = subprocess.Popen(
            [os.environ["MIHOMO_BIN"], "-d", self.directory.name, "-f", str(config)],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                errors = self.process.communicate()[1].decode()
                self.directory.cleanup()
                raise RuntimeError(f"Mihomo failed to start: {errors}")
            try:
                with socket.create_connection((self.host, self.port), timeout=0.1):
                    # Mihomo starts its providers and UDP listener asynchronously.
                    time.sleep(0.1)
                    return
            except OSError:
                time.sleep(0.01)
        self.close()
        raise RuntimeError("Mihomo did not start")

    def close(self):
        try:
            super().close()
        finally:
            self.directory.cleanup()


class SocksTests(unittest.TestCase):
    def setUp(self):
        self.resources = contextlib.ExitStack()
        self.addCleanup(self.resources.close)
        self.proxy = self.resource(Proxy())
        self.echo = self.resource(Echo())

    def resource(self, value):
        self.resources.callback(value.close)
        return value

    def association(self, proxy=None, **kwargs):
        control, relay = (proxy or self.proxy).associate(**kwargs)
        self.resource(control)
        return control, relay

    def roundtrip(self, client, relay, endpoint=None, payload=b"hello UDP", domain=False):
        endpoint = endpoint or self.echo.endpoint
        packet = b"\x00\x00\x00" + address(*endpoint, domain=domain) + payload
        client.sendto(packet, relay)
        data, source = client.recvfrom(65536)
        self.assertEqual(source[:2], relay)
        self.assertEqual(data[:3], b"\x00\x00\x00")
        target, size = unpack_address(data[3:])
        self.assertEqual(target[1], endpoint[1])
        if not domain:
            self.assertEqual(target[0], endpoint[0])
        self.assertEqual(len(data) - 3 - size, len(payload))
        self.assertEqual(data[3 + size:], payload)

    def test_udp_relay_range(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            for _ in range(50):
                busy = self.resource(udp_client())
                port = busy.getsockname()[1]
                other = port + 1 if port < 65535 else port - 1
                try:
                    probe.bind(("127.0.0.1", other))
                    break
                except OSError:
                    busy.close()
            else:
                self.skipTest("no consecutive UDP ports available")
            low, high = sorted((port, other))
            proxy = self.resource(Proxy("-U", f"{low}-{high}"))
        _, relay = self.association(proxy)
        self.assertEqual(relay[1], other)
        self.roundtrip(self.resource(udp_client()), relay)
        with proxy.connect() as control:
            control.sendall(b"\x05\x03\x00" + address("0.0.0.0", 0))
            self.assertEqual(reply(control)[0], 1)
        busy.close()
        _, second = self.association(proxy)
        self.assertEqual(second[1], port)

    def test_invalid_udp_relay_range(self):
        for value in ("", "0-1", "2-1", "1-65536", "1", "1-", "1-2x", "-1-2"):
            with self.subTest(value=value):
                result = subprocess.run(RUNNER + [PROGRAM, "-U", value], capture_output=True, timeout=3)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"-U min-max", result.stderr)

    def test_ipv4_and_binary_payloads(self):
        _, relay = self.association()
        self.assertEqual(relay[0], "127.0.0.1")
        self.assertNotEqual(relay[1], 0)
        client = self.resource(udp_client())
        for payload in (b"", b"hello", bytes(range(256)), os.urandom(60000), os.urandom(65497)):
            self.roundtrip(client, relay, payload=payload)

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux batching")
    def test_batched_large_and_small_responses(self):
        _, relay = self.association()
        client = self.resource(udp_client())
        for host in ("127.0.0.1", "::1"):
            try:
                server = self.resource(udp_client(host))
                stranger = self.resource(udp_client(host))
            except OSError:
                continue
            endpoint = server.getsockname()[:2]
            client.sendto(b"\x00\x00\x00" + address(*endpoint) + b"establish", relay)
            _, egress = server.recvfrom(65536)
            for index, payloads in enumerate(((b"small", os.urandom(60000)),
                                             (os.urandom(60000), b""))):
                # Queue both replies before the worker can receive either one.
                self.proxy.process.send_signal(signal.SIGSTOP)
                os.waitpid(self.proxy.process.pid, os.WUNTRACED)
                try:
                    if index:
                        stranger.sendto(b"unsolicited", egress)
                    for payload in payloads:
                        server.sendto(payload, egress)
                finally:
                    self.proxy.process.send_signal(signal.SIGCONT)
                for payload in payloads:
                    data, source = client.recvfrom(65536)
                    self.assertEqual(source[:2], relay)
                    self.assertEqual(data[:3], b"\x00\x00\x00")
                    target, size = unpack_address(data[3:])
                    self.assertEqual(target, endpoint)
                    self.assertEqual(data[3 + size:], payload)

    def test_domain_destination(self):
        proxy = self.resource(Proxy("-b", "127.0.0.1"))
        _, relay = self.association(proxy)
        client = self.resource(udp_client())
        self.roundtrip(client, relay, endpoint=("localhost", self.echo.endpoint[1]), domain=True)

    def test_multiple_destinations(self):
        other = self.resource(Echo())
        _, relay = self.association()
        client = self.resource(udp_client())
        for endpoint in (self.echo.endpoint, other.endpoint, self.echo.endpoint):
            self.roundtrip(client, relay, endpoint=endpoint)

    def test_isolated_associations(self):
        _, relay1 = self.association()
        _, relay2 = self.association()
        self.assertNotEqual(relay1, relay2)
        first = self.resource(udp_client())
        second = self.resource(udp_client())
        self.roundtrip(first, relay1, payload=b"first")
        self.roundtrip(second, relay2, payload=b"second")
        packet = b"\x00\x00\x00" + address(*self.echo.endpoint) + b"wrong association"
        second.sendto(packet, relay1)
        with self.assertRaises(socket.timeout):
            second.recvfrom(65536)
        self.roundtrip(first, relay1)

    def test_authentication_and_fragmented_handshake(self):
        proxy = self.resource(Proxy("-u", "test-user", "-P", "test-password"))
        with self.assertRaises(PermissionError):
            proxy.connect()
        with self.assertRaises(PermissionError):
            proxy.connect(("test-user", "incorrect"))
        _, relay = self.association(proxy, credentials=("test-user", "test-password"), fragmented=True)
        self.roundtrip(self.resource(udp_client()), relay)

    def test_auth_once(self):
        proxy = self.resource(Proxy("-1", "-u", "user", "-P", "password"))
        control, _ = self.association(proxy, credentials=("user", "password"))
        control.close()
        _, relay = self.association(proxy)
        self.roundtrip(self.resource(udp_client()), relay)

    def test_whitelist(self):
        proxy = self.resource(Proxy("-w", "127.0.0.1", "-u", "user", "-P", "password"))
        _, relay = self.association(proxy)
        self.roundtrip(self.resource(udp_client()), relay)

    def test_explicit_client_port(self):
        client = self.resource(udp_client())
        _, relay = self.association(source_port=client.getsockname()[1])
        stranger = self.resource(udp_client())
        packet = b"\x00\x00\x00" + address(*self.echo.endpoint) + b"wrong port"
        stranger.sendto(packet, relay)
        with self.assertRaises(socket.timeout):
            stranger.recvfrom(65536)
        self.roundtrip(client, relay)

    def test_wrong_source_ip_cannot_claim_association(self):
        _, relay = self.association()
        stranger = self.resource(udp_client("127.0.0.2"))
        stranger.sendto(b"\x00\x00\x00" + address(*self.echo.endpoint) + b"wrong IP", relay)
        with self.assertRaises(socket.timeout):
            stranger.recvfrom(65536)
        self.roundtrip(self.resource(udp_client()), relay)

    def test_invalid_datagrams_do_not_claim_port(self):
        _, relay = self.association()
        stranger = self.resource(udp_client())
        destination = address(*self.echo.endpoint)
        malformed = [
            b"", b"\x00", b"\x00\x00\x00", b"\x00\x00\x00\x02",
            b"\x01\x00\x00" + destination, b"\x00\x01\x00" + destination,
            b"\x00\x00\x01" + destination, b"\x00\x00\x80" + destination,
            b"\x00\x00\x00\x01\x7f", b"\x00\x00\x00\x04" + b"\x00" * 15,
            b"\x00\x00\x00\x03\x00\x00\x35",
            b"\x00\x00\x00\x03\x09localhost",
            b"\x00\x00\x00\x03\x03a\x00b\x00\x35",
            b"\x00\x00\x00" + address("127.0.0.1", 0),
        ]
        for packet in malformed:
            stranger.sendto(packet, relay)
        with self.assertRaises(socket.timeout):
            stranger.recvfrom(65536)
        self.assertEqual(self.echo.sources, [])
        self.roundtrip(self.resource(udp_client()), relay)

    def test_unsolicited_target_response_dropped(self):
        _, relay = self.association()
        client = self.resource(udp_client())
        self.roundtrip(client, relay)
        egress = self.echo.sources[-1]
        stranger = self.resource(udp_client())
        stranger.sendto(b"unsolicited", egress)
        with self.assertRaises(socket.timeout):
            client.recvfrom(65536)
        self.roundtrip(client, relay)

    def test_oversized_response_dropped_without_truncation(self):
        _, relay = self.association()
        client = self.resource(udp_client())
        target = self.resource(udp_client())
        client.sendto(b"\x00\x00\x00" + address(*target.getsockname()) + b"request", relay)
        data, egress = target.recvfrom(65536)
        self.assertEqual(data, b"request")
        target.sendto(b"x" * 65507, egress)
        with self.assertRaises(socket.timeout):
            client.recvfrom(65536)
        target.sendto(b"normal reply", egress)
        packet, _ = client.recvfrom(65536)
        self.assertEqual(packet[10:], b"normal reply")

    def test_target_cache_evicts_oldest_endpoint(self):
        _, relay = self.association()
        client = self.resource(udp_client())
        targets = [self.resource(udp_client()) for _ in range(257)]
        first_egress = None
        for index, target in enumerate(targets):
            client.sendto(b"\x00\x00\x00" + address(*target.getsockname()) + b"request", relay)
            data, egress = target.recvfrom(65536)
            self.assertEqual(data, b"request")
            if not index:
                first_egress = egress
        targets[0].sendto(b"evicted", first_egress)
        with self.assertRaises(socket.timeout):
            client.recvfrom(65536)
        client.sendto(b"\x00\x00\x00" + address(*targets[0].getsockname()) + b"refresh", relay)
        data, egress = targets[0].recvfrom(65536)
        self.assertEqual(data, b"refresh")
        targets[0].sendto(b"accepted again", egress)
        packet, _ = client.recvfrom(65536)
        self.assertEqual(packet[10:], b"accepted again")

    def test_control_close_releases_sockets(self):
        control, relay = self.association()
        client = self.resource(udp_client())
        self.roundtrip(client, relay)
        control.close()
        time.sleep(0.05)
        # Binding the exact relay port proves that the server released it.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(relay)
        client.sendto(b"\x00\x00\x00" + address(*self.echo.endpoint) + b"closed", relay)
        with self.assertRaises(socket.timeout):
            client.recvfrom(65536)

    def test_control_reset(self):
        control, relay = self.association()
        client = self.resource(udp_client())
        self.roundtrip(client, relay)
        control.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        control.close()
        time.sleep(0.05)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(relay)

    def test_control_close_under_udp_load(self):
        control, relay = self.association()
        client = self.resource(udp_client())
        packet = b"\x00\x00\x00" + address(*self.echo.endpoint) + b"x" * 1200
        stop = threading.Event()

        def flood():
            while not stop.is_set():
                try:
                    client.sendto(packet, relay)
                except OSError:
                    return

        worker = threading.Thread(target=flood, daemon=True)
        worker.start()
        try:
            time.sleep(0.05)
            control.close()
            deadline = time.monotonic() + 1
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                while True:
                    try:
                        probe.bind(relay)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.01)
        finally:
            stop.set()
            worker.join(timeout=1)

    def test_idle_timeout(self):
        proxy = self.resource(Proxy("-t", "1"))
        control, _ = self.association(proxy)
        control.settimeout(2)
        self.assertEqual(control.recv(1), b"")

    def test_udp_activity_refreshes_timeout(self):
        proxy = self.resource(Proxy("-t", "1"))
        control, relay = self.association(proxy)
        client = self.resource(udp_client())
        for _ in range(4):
            self.roundtrip(client, relay)
            time.sleep(0.35)
        self.roundtrip(client, relay)
        control.settimeout(2)
        self.assertEqual(control.recv(1), b"")

    def test_tcp_connect_and_pipelined_payload(self):
        echo = self.resource(Echo(tcp=True))
        control = self.resource(socket.create_connection((self.proxy.host, self.proxy.port), timeout=2))
        payload = b"TCP payload coalesced with SOCKS request"
        control.sendall(b"\x05\x01\x00\x05\x01\x00" + address(*echo.endpoint) + payload)
        self.assertEqual(receive(control, 2), b"\x05\x00")
        self.assertEqual(reply(control)[0], 0)
        self.assertEqual(receive(control, len(payload)), payload)

    def tcp_pair(self, proxy=None):
        """A client connected through the proxy, and the server's end of that connection."""
        proxy = proxy or self.proxy
        with socket.create_server(("127.0.0.1", 0)) as listener:
            listener.settimeout(2)
            client = self.resource(proxy.connect())
            client.sendall(b"\x05\x01\x00" + address(*listener.getsockname()))
            self.assertEqual(reply(client)[0], 0)
            server = self.resource(listener.accept()[0])
        server.settimeout(2)
        return client, server

    def test_tcp_reply_after_client_finished_sending(self):
        client, server = self.tcp_pair()
        client.sendall(b"request")
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(receive(server, 7), b"request")
        self.assertEqual(server.recv(1), b"")
        time.sleep(0.1)
        payload = os.urandom(300000)
        sender = threading.Thread(target=lambda: (server.sendall(payload), server.close()))
        sender.start()
        self.assertEqual(receive(client, len(payload)), payload)
        self.assertEqual(client.recv(1), b"")
        sender.join()

    def test_tcp_upload_after_server_finished_sending(self):
        client, server = self.tcp_pair()
        server.sendall(b"hello")
        server.shutdown(socket.SHUT_WR)
        self.assertEqual(receive(client, 5), b"hello")
        self.assertEqual(client.recv(1), b"")
        client.sendall(b"upload")
        self.assertEqual(receive(server, 6), b"upload")
        client.close()
        self.assertEqual(server.recv(1), b"")

    def test_tcp_reset_after_half_close(self):
        client, server = self.tcp_pair()
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(server.recv(1), b"")
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        client.close()
        with contextlib.suppress(ConnectionResetError):
            self.assertEqual(server.recv(1), b"")

    def test_unsupported_command_and_address(self):
        for command, atyp, status in ((2, 1, 7), (3, 2, 8)):
            control = self.resource(self.proxy.connect())
            tail = address("0.0.0.0", 0) if atyp == 1 else bytes([atyp])
            control.sendall(bytes([5, command, 0]) + tail)
            self.assertEqual(reply(control)[0], status)

    def test_malformed_association(self):
        for packet in (b"\x05\x03\x01" + address("0.0.0.0", 0), b"\x05\x03\x00\x03\x00\x00\x00"):
            control = self.resource(self.proxy.connect())
            control.sendall(packet)
            self.assertEqual(reply(control)[0], 1)

    def test_ipv6_destinations_over_ipv4_control(self):
        try:
            echo = self.resource(Echo("::1"))
        except OSError:
            self.skipTest("IPv6 unavailable")
        _, relay = self.association()
        self.roundtrip(self.resource(udp_client()), relay, endpoint=echo.endpoint)

    def test_ipv6_control_and_mixed_destinations(self):
        try:
            proxy = self.resource(Proxy(host="::1"))
            echo = self.resource(Echo("::1"))
        except OSError:
            self.skipTest("IPv6 unavailable")
        _, relay = self.association(proxy, request_host="::", fragmented=True)
        self.assertEqual(relay[0], "::1")
        client = self.resource(udp_client("::1"))
        self.roundtrip(client, relay, endpoint=echo.endpoint)
        self.roundtrip(client, relay)

    def test_ipv4_mapped_control(self):
        try:
            proxy = self.resource(Proxy(host="::"))
        except OSError:
            self.skipTest("IPv6 unavailable")
        proxy.host = "127.0.0.1"
        _, relay = self.association(proxy)
        self.assertEqual(relay[0], "127.0.0.1")
        self.roundtrip(self.resource(udp_client()), relay)

    def test_outgoing_bind_address(self):
        proxy = self.resource(Proxy("-b", "127.0.0.2"))
        _, relay = self.association(proxy)
        self.roundtrip(self.resource(udp_client()), relay)
        self.assertEqual(self.echo.sources[-1][0], "127.0.0.2")

    def test_many_sessions_do_not_leak_descriptors(self):
        path = Path(f"/proc/{self.proxy.process.pid}/fd")
        if not path.is_dir():
            self.skipTest("requires procfs")
        # A completed worker is collected when the next connection is accepted.
        with self.proxy.connect():
            pass
        time.sleep(0.05)
        before = len(list(path.iterdir()))
        for _ in range(30):
            control, relay = self.proxy.associate()
            with control, udp_client() as client:
                self.roundtrip(client, relay)
        time.sleep(0.1)
        with self.proxy.connect():
            pass
        time.sleep(0.05)
        self.assertLessEqual(len(list(path.iterdir())), before + 1)

    @unittest.skipUnless(os.environ.get("MIHOMO_BIN"), "set MIHOMO_BIN to test Mihomo")
    def test_mihomo_udp_with_authentication(self):
        upstream = self.resource(Proxy("-u", "test-user", "-P", "test-password"))
        mihomo = self.resource(Mihomo(upstream))
        _, relay = self.association(mihomo)
        if relay[0] == "0.0.0.0":
            relay = (mihomo.host, relay[1])
        client = self.resource(udp_client())
        client.settimeout(2)
        # Mihomo's SOCKS inbound uses a 16 KiB datagram buffer, including headers.
        for payload in (b"Mihomo UDP", bytes(range(256)), os.urandom(16000)):
            self.roundtrip(client, relay, payload=payload)
        try:
            echo = self.resource(Echo("::1"))
        except OSError:
            return
        self.roundtrip(client, relay, endpoint=echo.endpoint)

    @unittest.skipUnless(os.environ.get("MIHOMO_BIN"), "set MIHOMO_BIN to test Mihomo")
    def test_mihomo_tcp_with_authentication(self):
        upstream = self.resource(Proxy("-u", "test-user", "-P", "test-password"))
        mihomo = self.resource(Mihomo(upstream))
        echo = self.resource(Echo(tcp=True))
        control = self.resource(mihomo.connect())
        control.sendall(b"\x05\x01\x00" + address(*echo.endpoint))
        self.assertEqual(reply(control)[0], 0)
        payload = b"Mihomo TCP regression"
        control.sendall(payload)
        self.assertEqual(receive(control, len(payload)), payload)


if __name__ == "__main__":
    unittest.main(verbosity=2)
