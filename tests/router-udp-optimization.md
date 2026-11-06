# UDP backpressure optimization

Measured on the ARMv7/musl Linux 4.4.60 router, with the computer as client over
5 GHz Wi-Fi. These are real one-way iperf3 UDP receivers, not UDP echo throughput
or an Internet-capacity guarantee. TCP forwarding was not changed in this pass.

## Retained changes

- `sendmmsg` could send a prefix and then return `EAGAIN`. The old flush discarded
  the unsent suffix. Keep its cursor and retry after `POLLOUT`; handle `EINTR`
  and retain the scalar fallback for kernels without `sendmmsg`.
- Pause datagram reads while blocked, including client reads: large replies
  reference the shared receive buffer. TCP control-close checks and idle timeout
  remain live. Permanent send errors cannot strand subsequent queued packets.
- Preserve the four-slot / 6-KiB small-reply queue and scatter/gather large sends.
  No four-full-datagram receive pool or extra 192-KiB association allocation.
- On Linux, grow only the lazily created egress receive sockets when their
  existing buffer is below 256 KiB. This absorbs replies while client output is
  backpressured. Respect kernel limits and leave larger existing buffers alone.

On this router the socket receive limit grows from 163,840 to 327,680 bytes;
Linux clamps the request and doubles it. Queued kernel memory is demand-driven.
There are at most two egress sockets per association. Global socket limits,
firewall, IRQ placement and production-service affinity were not changed.
Client receive-buffer expansion and send-buffer-only tuning were not retained:
they did not demonstrate an upload gain.

## Final portable artifact

`build/microsocks-armv7-musleabi`: static, stripped ARM EABI5, ARMv7 soft-float,
**78,928 bytes (77.1 KiB)**. This is 80 bytes smaller than the previous
79,008-byte release; no extra runtime library is introduced.

SHA256: `f720eea212f89cb1bc91960bd2bdc5952a71476a738796a92ba1e97ab27f40f4`.

## Actual receiver results

PC iperf3 3.22, router iperf3 3.18, 1,200-byte payloads. Each run omits one
warm-up second, then measures three seconds. All test processes use the default
all-core scheduler. Baseline/final comparisons use alternating ABBA order.

Both paths use the same in-process SOCKS benchmark shim and matched `-w 160K`
iperf buffers. The latter avoids overflowing the router-loopback iperf receiver
itself; it is test configuration, not a claimed server optimization. UDP framing
uses scatter/gather inside iperf, without an extra Python or local forwarding hop.

| 200-Mbps download offer, final artifact | Baseline receiver / loss | Final receiver / loss |
| --- | ---: | ---: |
| Pair 1 | 194.65 Mbps / 2.658% | 200.00 Mbps / 0.000% |
| Pair 2 | 195.70 Mbps / 2.142% | 199.81 Mbps / 0.056% |

The final binary passed the receiver gate of at least 198 Mbps and at most 1%
loss in both runs. Proxy-process CPU averaged approximately 76.6% in both
versions; this excludes interrupt CPU. Earlier matched runs reached
200.02/200.01 Mbps with 0% measured loss. Wireless results remain variable.

| Actual PC Mihomo → final router → iperf | Upload receiver / loss | Download receiver / loss |
| --- | ---: | ---: |
| Final artifact, 100-Mbps offer | 99.92 Mbps / 0.080% | 100.01 Mbps / 0.000% |
| Earlier buffer-trial candidate, 200-Mbps offer | 192.33 Mbps / 3.871% | 197.12 Mbps / 1.441% |

The 100-Mbps Mihomo run passed both directions' 98-Mbps / 1%-loss gates.
The 200-Mbps row predates final packaging and includes the client-buffer trial
that was subsequently reverted; it is not a final-artifact measurement.
**Do not claim loss-free Mihomo at 200 Mbps, an upload improvement, or 300–500 Mbps
UDP capacity.** Upload remained roughly 190–196 Mbps at a 200-Mbps offer, with
percent-level loss. The large `recvmmsg` trials did not improve approximately
250–265-Mbps download at a 300-Mbps offer and were removed.

Omitted startup intervals did lose packets. A steady interval with 0% loss is
not a promise about the whole transfer; kernel-counter snapshots also cover
warm-up and can show losses excluded from the steady receiver statistics.

## Focused verification

- A real relay integration injector forces `EAGAIN` and partial `sendmmsg` sends.
  All three targeted cases timed out before the fix and passed after it.
- Cases cover mixed small/60,000-byte/empty replies, framing, unsolicited-source
  rejection, IPv4/IPv6 and multiple destinations. The scalar-path build also
  passed these cases; TCP pipelining and actual Mihomo authenticated TCP passed.
- The final ARM artifact answered real WAN DNS through IPv4 `1.1.1.1` and IPv6
  `2606:4700:4700::1111`, in addition to the receiver benchmarks above.

```sh
make test-backpressure
make arm ZIG=/path/to/zig
llvm-strip build/microsocks-armv7-musleabi
```

For a receiver benchmark, run router iperf3 in a separate terminal with
`iperf3 -s -B 127.0.0.1 -p 52012`, and run the authenticated proxy on port 1080.
On the computer, set `ROUTER_IP`, `SOCKS_BENCH_USER` and exported
`SOCKS_BENCH_PASSWORD` to your own values; do not print credentials.

```sh
mkdir -p build
cc -O2 -Wall -Wextra -Werror -std=c99 -shared -fPIC -pthread \
  tests/iperf_socks.c -ldl -o build/socks-connect.so
python3 tests/bench_iperf.py --host "$ROUTER_IP" --target-port 52012 \
  --proxy final=1080 --no-direct --library build/socks-connect.so \
  --rate 200M --length 1200 --omit 1 --time 3 --socket-buffer 160K \
  --direction both --output build/udp-receiver.json
```

Raw captures are in `build/udp-opt.snri94jg/`: `release-200M.json`,
`release-mihomo-100M.json`, `final-matched-200M.json` and
`final-mihomo-200M.json`. The latter two are preceding candidate measurements.
Temporary router services, test directories and local private credentials are
removed after delivery; the installed `/usr/bin/microsocks` service is unchanged.
