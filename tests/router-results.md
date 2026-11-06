# ARMv7 router validation

These results describe the initial UDP release. See [router-ab.md](router-ab.md)
for the newer artifact and follow-up network measurements.

Tested on Linux 4.4.60, four ARMv7 cores, musl, approximately 190 MiB RAM.
The router did not need Python, a compiler, or any additional runtime package.

## Artifact

- `build/microsocks-armv7-musleabi`: static ARM EABI5, soft-float, stripped.
- Size: **78,312 bytes (76.48 KiB)**.
- SHA-256: `f87ec1a507379ddbf0ca8e467fd7b80e7e81dfda5a1f84332c1b681de4af0300`.
- Built with Zig 0.13.0: `make arm`.

## Correctness

- Native Linux: 28 tests passed.
- The delivered ARM binary under QEMU: 28 tests passed.
- AddressSanitizer + UndefinedBehaviorSanitizer: 28 tests passed.
- Computer → IPv6 → physical router: 13 tests passed, including real Mihomo
  authenticated TCP/UDP and public DNS through the router's Internet egress.
- IPv4/IPv6 targets, mixed destinations, domain resolution, zero-length and
  60,000-byte UDP payloads, fragmented TCP handshakes, port pinning, association
  isolation, malformed packets and TCP-close cleanup were exercised.
- A dedicated test verifies TCP-close cleanup during continuous UDP traffic.

## Native router benchmark

Echo server, traffic generator and proxy all ran natively on the router.
One UDP association, 32 outstanding packets, five seconds per case. Throughput
counts echoed application payload once, excluding SOCKS/IP headers.

| Payload | Initial UDP implementation | Delivered version | Delivered packets/s | Proxy CPU |
| --- | ---: | ---: | ---: | ---: |
| 64 bytes | 6.53 Mbps | 7.96 Mbps | 15,552 | 65.8% |
| 1,200 bytes | 112.76 Mbps | **135.43 Mbps** | 14,107 | 68.6% |
| 8,192 bytes | 506.60 Mbps | 536.86 Mbps | 8,192 | 74.0% |

CPU percentage is for the proxy process, with one core = 100%; generator and
echo CPU are excluded. All received payloads matched. These are loopback
microbenchmarks, not WAN speed or Ethernet line-rate guarantees. Outstanding
packets at the deadline are not counted as received.

Optimizations: scatter/gather replies avoid copying payloads; disabled idle
timeouts do not read the clock per packet; bounded batches amortize `poll`.
Large packets and DNS lookups yield between polls to preserve responsiveness.
The 1,200-byte case improved by approximately 20% over the initial UDP version.

## Resource lifecycle

The authenticated router process was also tested with 32 simultaneous active
UDP associations and then left idle:

| State | Virtual memory | Threads | Open descriptors |
| --- | ---: | ---: | ---: |
| Before | 296 KiB | 1 | 9 |
| 32 UDP associations | 4,092 KiB | 33 | 105 |
| After close and worker collection | 296 KiB | 1 | 9 |

This is approximately 119 KiB of virtual address space per active association;
it is not an RSS measurement. The old kernel's RSS counters are delayed and
`smaps` is unavailable, so no precise physical-memory claim is made. Idle
associations block in `poll` rather than running a timer loop.

## Reproduce

Build on the computer:

```sh
make arm arm-probe
MIHOMO_BIN=mihomo make test
MICROSOCKS_RUNNER=qemu-arm-static MIHOMO_BIN=mihomo \
  python3 tests/test_socks.py build/microsocks-armv7-musleabi
```

Copy the two ARM executables into a private temporary directory on the router.
From that directory, start the test servers in separate shells:

```sh
./udp_probe-armv7 echo 41100
./microsocks-armv7-musleabi -q -i :: -p 41080 -u test-user -P test-password
```

Allow TCP 41080 and the router's ephemeral UDP range **only from the testing
computer**, or test from the trusted LAN. Then run on the computer:

```sh
MICROSOCKS_ROUTER_HOST='router-ip-address' MIHOMO_BIN=mihomo \
  python3 tests/test_router.py
```

For the benchmark, start an additional unauthenticated, loopback-only proxy
on the router and pass its process ID to the probe:

```sh
./microsocks-armv7-musleabi -q -i 127.0.0.1 -p 41081 &
pid=$!
./udp_probe-armv7 direct 0 41100 1200 5 32 0
./udp_probe-armv7 socks 41081 41100 1200 5 32 "$pid"
kill "$pid"
```

Stop all test servers and remove temporary firewall rules afterwards.
