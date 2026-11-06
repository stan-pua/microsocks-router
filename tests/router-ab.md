# UDP optimization A/B

Historical first optimization pass. The [UDP backpressure follow-up](router-udp-optimization.md)
supersedes this artifact and fixes dropped unsent replies on socket congestion.

The [subsequent direct iperf3 and SOCKS TCP tests](router-iperf.md) correct the
interpretation of the echo results below: direct UDP reaches about 100 Mbps in
both directions with little loss, so severe echo loss cannot be attributed to
wireless capacity alone.

These are follow-up measurements on the same ARMv7/musl router. The baseline
is our previous UDP release, not TCP-only upstream microsocks.

## Retained changes

- Connect the client-facing UDP socket only after a valid forwarded packet
  pins the client endpoint. Reply sends reuse its cached route.
- On Linux, batch up to four small replies with `sendmmsg`. The payload queue
  is bounded to 6 KiB per association, plus small metadata. Flush at the end
  of each poll iteration; do not wait for a full batch. Large datagrams retain
  the scatter/gather send path. Handle partial sends/EINTR and fall back to
  `sendmsg` if the kernel does not implement `sendmmsg`.
- Other platforms retain scalar sending. TCP, authentication and endpoint
  validation remain unchanged.

Artifact delivered during this pass: **79,008 bytes (77.2 KiB)**,
696 bytes / 0.89% larger than the previous 78,312-byte release.

SHA256: `becde32912ccdcac322053c28eeb6a010b2e8835d26fc7f6a62963156dc21852`.

## Native router results

Generator, echo and proxy on separate router cores; 32 outstanding datagrams;
three seconds per measurement. Payload throughput counts each echoed payload
once, not both directions.

| Payload | Previous release | Optimized |
| --- | ---: | ---: |
| 1,200 B, release A/B | 137.89 Mbps / 14,364 pps | 148.05 Mbps / 15,422 pps |
| 64 B, compact-queue A/B | 16,388 pps | 17,509 pps |

Both release A/B runs used 68.66% proxy-process CPU (one core = 100%). All
received payloads matched. Outstanding packets at the deadline are excluded;
this is not a zero-loss assertion or an Internet exit speed measurement.

The earlier eight-slot / 16-KiB reply queue gave 149.18 Mbps versus the compact
four-slot / 6-KiB queue's 148.47 Mbps in the adjacent experiment. The larger
queue was rejected: negligible extra throughput for substantially more memory.

## Computer-to-router measurements

The computer was switched to 5 GHz during the session. Confirmed frequency
5,805 MHz, 80-MHz channel; observed negotiated rates were RX 1,080.6 / TX 720.6
Mbps. PHY rates are not application throughput guarantees.

Use the paced generator for these results. Initial echo-count window tests
could underfeed after loss or long delays; they were superseded. The direct
and SOCKS paths now use identical client socket-buffer settings.

| Path, 1,200-B payload | Offered | Received during test | Missing after 200-ms drain |
| --- | ---: | ---: | ---: |
| Direct computer → router UDP echo | 99.99 Mbps | 66.66 Mbps | 10,017 / 31,249 |
| Computer → final SOCKS → router-local echo | 99.99 Mbps | 35.82 Mbps | 19,868 / 31,249 |
| Computer → real Mihomo → final SOCKS → router-local echo | 60.00 Mbps | 39.40 Mbps | 6,254 / 18,749 |

Each row is a separate three-second run, not a simultaneous comparison. No
payload mismatches occurred. The paced sender achieved the offered rate;
client CPU was 5.7–9.0%, so it was not CPU-bound in these selected runs.

**No stable wireless speed improvement was demonstrated.** Short interleaved
100-Mbps runs varied substantially: baseline 41.48/39.26 Mbps versus route-cache
only 29.14/48.84 Mbps. Do not substitute the 148-Mbps loopback result for actual
Mihomo, wireless or WAN throughput. This fixture echoes on the router; it does
not measure a third-party Internet destination.

IPv6 UDP receive/send buffer errors increased under load. Increasing only
per-socket limits reduced some error counts but did not produce a stable
throughput gain; that experiment was reverted. No global buffer, conntrack,
firewall or CPU-affinity configuration change was retained. A wired measurement
would isolate the wireless/queueing variables before further speed claims.

## Minimal verification and reproduction

Only three focused router checks were run for the release (0.297 seconds):
binary/zero/large IPv4 payloads, mixed IPv4/IPv6 destinations, and real Mihomo
UDP. The previous full QEMU/sanitizer suite was not repeated.

Start the helper and an authenticated test proxy in a private router directory:

```sh
./udp_probe-armv7 echo 41100 &
./microsocks-armv7-musleabi -q -i :: -p 51084 -u test-user -P test-password
```

From the computer, using the router's numeric IPv6 address:

```sh
python3 tests/bench_network.py "$ROUTER_IPV6" 51084 --rate-mbps 60 --seconds 3
```

For a direct control, `udp_probe-armv7 echo-net 51100 "$ROUTER_IPV6"
"$CLIENT_IPV6"` binds the specified address and accepts only that IPv6 client.
Then use the same computer command with port 51100 and `--direct`. Permit only
the trusted test client if firewall access is needed; never open a public echo
service. Retained raw captures are in `build/router-ab-*.txt`.

The release binary was copied to router `/tmp/microsocks-udp`; private test
processes/directories were removed. Existing services were not restarted and
`/usr/bin/microsocks` was not replaced. `/tmp` remains volatile.
