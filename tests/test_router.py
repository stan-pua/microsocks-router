#!/usr/bin/env python3
import contextlib
import os
import socket
import struct
import time
import unittest

from test_socks import Mihomo, Proxy, address, receive, reply, udp_client, unpack_address


CREDENTIALS = ("test-user", "test-password")


class Router(Proxy):
    def __init__(self):
        self.host = os.environ["MICROSOCKS_ROUTER_HOST"]
        self.port = int(os.environ.get("MICROSOCKS_ROUTER_PORT", "41080"))


@unittest.skipUnless(os.environ.get("MICROSOCKS_ROUTER_HOST"), "set MICROSOCKS_ROUTER_HOST")
class RouterTests(unittest.TestCase):
    def setUp(self):
        self.resources = contextlib.ExitStack()
        self.addCleanup(self.resources.close)
        self.router = Router()
        self.echo_port = int(os.environ.get("MICROSOCKS_ROUTER_ECHO_PORT", "41100"))

    def resource(self, value):
        self.resources.callback(value.close)
        return value

    def associate(self, proxy=None, **kwargs):
        if proxy is None:
            proxy = self.router
            kwargs.setdefault("credentials", CREDENTIALS)
        control, relay = proxy.associate(**kwargs)
        self.resource(control)
        if relay[0] in ("0.0.0.0", "::"):
            relay = (proxy.host, relay[1])
        family_host = "::" if ":" in relay[0] else "127.0.0.1"
        client = self.resource(udp_client(family_host))
        client.settimeout(4)
        return control, client, relay

    def exchange(self, client, relay, host="127.0.0.1", payload=b"router UDP", domain=False):
        client.sendto(b"\x00\x00\x00" + address(host, self.echo_port, domain) + payload, relay)
        data, source = client.recvfrom(65536)
        self.assertEqual(source[:2], relay)
        self.assertEqual(data[:3], b"\x00\x00\x00")
        target, size = unpack_address(data[3:])
        self.assertEqual(target[1], self.echo_port)
        self.assertEqual(data[3+size:], payload)
        if not domain:
            self.assertEqual(target[0], host)

    def test_authentication(self):
        with self.assertRaises(PermissionError):
            self.router.connect()
        with self.assertRaises(PermissionError):
            self.router.connect((CREDENTIALS[0], "incorrect"))
        with self.router.connect(CREDENTIALS):
            pass

    def test_ipv4_binary_payloads(self):
        _, client, relay = self.associate()
        for payload in (b"", bytes(range(256)), os.urandom(1200), os.urandom(8192), os.urandom(60000)):
            self.exchange(client, relay, payload=payload)

    def test_ipv6_and_mixed_destinations(self):
        _, client, relay = self.associate(request_host="::")
        for host in ("::1", "127.0.0.1", "::1"):
            self.exchange(client, relay, host=host)

    def test_domain_and_fragmented_handshake(self):
        _, client, relay = self.associate(fragmented=True)
        self.exchange(client, relay, host="localhost", domain=True)

    def test_explicit_client_port(self):
        client = self.resource(udp_client("::" if ":" in self.router.host else "127.0.0.1"))
        client.settimeout(4)
        control, relay = self.router.associate(CREDENTIALS, source_port=client.getsockname()[1])
        self.resource(control)
        self.exchange(client, relay)

    def test_isolated_associations(self):
        _, first, relay1 = self.associate()
        _, second, relay2 = self.associate()
        self.assertNotEqual(relay1, relay2)
        self.exchange(first, relay1, payload=b"first")
        self.exchange(second, relay2, payload=b"second")
        second.sendto(b"\x00\x00\x00" + address("127.0.0.1", self.echo_port) + b"wrong", relay1)
        second.settimeout(0.3)
        with self.assertRaises(socket.timeout):
            second.recvfrom(65536)
        self.exchange(first, relay1)

    def test_invalid_packets_cannot_claim_port(self):
        _, stranger, relay = self.associate()
        target = address("127.0.0.1", self.echo_port)
        for packet in (b"", b"\x00\x00\x00", b"\x00\x00\x01"+target,
                       b"\x01\x00\x00"+target, b"\x00\x00\x00\x03\x00\x00\x35"):
            stranger.sendto(packet, relay)
        stranger.settimeout(0.3)
        with self.assertRaises(socket.timeout):
            stranger.recvfrom(65536)
        client = self.resource(udp_client("::" if ":" in relay[0] else "127.0.0.1"))
        client.settimeout(4)
        self.exchange(client, relay)

    def test_control_close(self):
        control, client, relay = self.associate()
        self.exchange(client, relay)
        control.close()
        time.sleep(0.3)
        client.sendto(b"\x00\x00\x00" + address("127.0.0.1", self.echo_port) + b"closed", relay)
        client.settimeout(0.5)
        try:
            with self.assertRaises(socket.timeout):
                client.recvfrom(65536)
        except ConnectionRefusedError:
            pass

    def test_tcp_connect(self):
        control = self.resource(self.router.connect(CREDENTIALS))
        payload = b"router TCP pipelined regression"
        control.sendall(b"\x05\x01\x00" + address("127.0.0.1", self.echo_port) + payload)
        self.assertEqual(reply(control)[0], 0)
        self.assertEqual(receive(control, len(payload)), payload)

    def dns(self, proxy=None):
        _, client, relay = self.associate(proxy)
        query = b"\xc0\xde\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
        for host in ("223.5.5.5", "1.1.1.1"):
            client.sendto(b"\x00\x00\x00" + address(host, 53) + query, relay)
            try:
                data, _ = client.recvfrom(65536)
            except socket.timeout:
                continue
            target, size = unpack_address(data[3:])
            response = data[3+size:]
            self.assertEqual(target, (host, 53))
            self.assertEqual(response[:2], query[:2])
            self.assertTrue(response[2] & 0x80)
            self.assertEqual(response[3] & 15, 0)
            self.assertGreater(struct.unpack("!H", response[6:8])[0], 0)
            return
        self.fail("no public DNS response through router UDP egress")

    def test_public_dns_egress(self):
        self.dns()

    @unittest.skipUnless(os.environ.get("MIHOMO_BIN"), "set MIHOMO_BIN")
    def test_mihomo_udp(self):
        mihomo = self.resource(Mihomo(self.router))
        _, client, relay = self.associate(mihomo)
        for host in ("127.0.0.1", "::1"):
            for payload in (bytes(range(256)), os.urandom(1200), os.urandom(16000)):
                self.exchange(client, relay, host, payload)

    @unittest.skipUnless(os.environ.get("MIHOMO_BIN"), "set MIHOMO_BIN")
    def test_mihomo_tcp(self):
        mihomo = self.resource(Mihomo(self.router))
        control = self.resource(mihomo.connect())
        control.sendall(b"\x05\x01\x00" + address("127.0.0.1", self.echo_port))
        self.assertEqual(reply(control)[0], 0)
        payload = b"computer -> Mihomo -> router -> TCP echo"
        control.sendall(payload)
        self.assertEqual(receive(control, len(payload)), payload)

    @unittest.skipUnless(os.environ.get("MIHOMO_BIN"), "set MIHOMO_BIN")
    def test_mihomo_public_dns_egress(self):
        mihomo = self.resource(Mihomo(self.router))
        self.dns(mihomo)


if __name__ == "__main__":
    unittest.main(verbosity=2)
