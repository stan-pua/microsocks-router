# Direct iperf3 and SOCKS5 TCP

Follow-up on the same 5-GHz computer/router link, using two actual iperf3
endpoints. Computer: iperf3 3.22. Router: temporary static ARMv7/musl iperf3
3.18 built from `https://downloads.es.net/pub/iperf/iperf-3.18.tar.gz` without
OpenSSL. No packages, kernel settings or production services were changed.

Upload means computer → router; download is the reverse. All rates below are
receiver payload Mbps. Tests ran separately, not simultaneously, except the
explicit bidirectional UDP test. TCP used one omitted warm-up second plus three
measured seconds; UDP used three seconds and 1,200-byte datagrams.

## TCP

| Path | Streams | Upload | Download |
| --- | ---: | ---: | ---: |
| Direct iperf3 | 1 | 529.65 | 308.29 |
| Original firmware microsocks | 1 | 545.11 | 296.75 |
| New UDP-capable microsocks | 1 | 546.25 | 271.94 |
| Real computer Mihomo → new microsocks | 1 | 483.28 | 303.04 |
| Direct iperf3 | 4 | 642.43 | 478.88 |
| New microsocks | 4 | 620.33 | 414.59 |

The new proxy's single-stream process CPU was approximately 43.6% uploading
and 14.2% downloading (one core = 100%, IRQ time excluded; measured over the
whole run including warm-up). TCP is not limited to the earlier tens-of-Mbps
UDP echo result. These short wireless runs cannot establish a precise regression
percentage: do not read the proxy's slightly higher upload than direct as an
acceleration claim, or the differing download runs as a proven code regression.

iperf3 does **not** natively support SOCKS5. The computer loaded the optional
`tests/iperf_socks.c` connect shim: both iperf control and TCP data connections
negotiate SOCKS5 CONNECT to router-local `127.0.0.1:52012`. The shim intercepts
connection setup only, restores socket settings afterwards, and does not copy
the measured data. No SSH data tunnel was used. Original/new proxy instances
had identical temporary authentication settings. The real Mihomo run added its
local SOCKS listener and MATCH rule pointing to the new router proxy.

## Direct UDP

| Offered per direction | Upload received / loss | Download received / loss |
| --- | ---: | ---: |
| 50 Mbps | 49.78 / 0% | 50.00 / 0% |
| 100 Mbps | 99.65 / 0.109% | 99.97 / 0% |
| 200 Mbps | 188.41 / 5.755% | 200.00 / 0% |
| 100 Mbps each, simultaneously | 98.64 / 1.289% | 99.82 / 0% |

**This corrects the interpretation of the earlier UDP echo tests.** The direct
link sustains about 100 Mbps in each direction, even simultaneously, with far
less loss than the echo fixture. The echo measurements are real observations
of that fixture/forwarding path, not the link's single-direction capacity.
They do not establish that Wi-Fi itself caused the severe loss. The remaining
UDP echo/forwarding limitation needs separate isolation; these direct UDP tests
do not prove that SOCKS UDP now achieves the same rates.

## Reproduction

In a private router directory, start the direct iperf server and a second server
bound only to router loopback for the proxied test. Use separate terminals or
temporary daemons and keep access restricted by the existing firewall.

```sh
./iperf3-armv7 -s -B :: -p 52011
./iperf3-armv7 -s -B 127.0.0.1 -p 52012
```

From the computer:

```sh
iperf3 -6 -c "$ROUTER_IPV6" -p 52011 -O 1 -t 3
iperf3 -6 -c "$ROUTER_IPV6" -p 52011 -O 1 -t 3 -R
iperf3 -6 -c "$ROUTER_IPV6" -p 52011 -O 1 -t 3 -P 4
iperf3 -6 -c "$ROUTER_IPV6" -p 52011 -u -b 100M -l 1200 -t 3 --bidir

cc -O2 -Wall -Wextra -std=c99 -shared -fPIC -pthread tests/iperf_socks.c \
  -ldl -o build/iperf3-bench/socks-connect.so
SOCKS_BENCH_HOST="$ROUTER_IPV6" SOCKS_BENCH_PORT=51084 \
  SOCKS_BENCH_USER=test-user SOCKS_BENCH_PASSWORD=test-password \
  LD_PRELOAD="$PWD/build/iperf3-bench/socks-connect.so" \
  iperf3 -6 -c "$ROUTER_IPV6" -p 52012 -O 1 -t 3
```

Port 51084 must be an authenticated temporary proxy using those test credentials.
Add `-R` or `-P 4` for the other TCP cases. The shim supports TCP only and requires
a dynamically linked computer iperf3; it is not part of the router release.

Raw JSON and summaries: `build/iperf3-bench/`. Temporary router servers and copies
were removed afterwards; `/usr/bin/microsocks` and `/tmp/microsocks-udp` were
not changed during this round.
