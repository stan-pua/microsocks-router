# Router CPU profiling

This profiles the pre-A/B release. See [router-ab.md](router-ab.md) for subsequent
changes; rerunning the sampler profiles current code, and its four call counters
do not include the subsequently added `sendmmsg` (which is visible in histograms).

Scope: explain the earlier single-association UDP loopback result, not claim a
WAN speed limit or deliver a speed fix. The production sources and 78,312-byte
ARM artifact were not changed. All tests used numeric IPv4 targets and 1,200-byte
payloads, so DNS resolution was outside the measured path.

## Main finding

The proxy core is saturated by kernel packet processing, including softirqs.
Its process CPU percentage alone understates the total core cost.

On the four-core ARMv7/musl router, a five-second run with generator on CPU1,
echo on CPU2 and proxy on CPU3 delivered 138.82 Mbps / 14,461 echoed packets/s:

| CPU3 time | Share |
| --- | ---: |
| User | 3.6% |
| System | 71.8% |
| Softirq | 23.2% |
| Idle | **1.4%** |

The proxy process reported 69.4% CPU; its own user/system tick increments were
10/337. The per-core table includes background work as well as the test. CPU3
handled 144,722 NET_RX softirqs during the run, approximately twice the 72,333
requests sent. `CONFIG_IRQ_TIME_ACCOUNTING=y` accounts interrupt time separately
from process CPU. The one UDP association runs in one proxy worker thread.

Across four earlier five-second runs, the uninstrumented proxy used 54 user
ticks and 1,310 system ticks: **96.0% of its CPU time was kernel time**.

## Sampling method and results

The Linux 4.4.60 kernel has no `CONFIG_PERF_EVENTS`, `CONFIG_FTRACE` or
`CONFIG_KPROBES`; installing a perf binary would not enable kernel sampling.
The optional `tests/profile_cpu.c` uses a 100 Hz `ITIMER_PROF` signal to record
ARM PC/LR histograms and count four calls. It is linked only into a diagnostic
binary. Counters are lock-free; no allocation or logging occurs per packet.
`tests/read_profile.py` symbolizes the result offline with LLVM.

20 seconds of traffic produced 1,407 samples:

| Attribution | Samples |
| --- | ---: |
| PC in `__syscall_cp_c` | **96.59%** |
| LR in `sendmsg` | 39.23% |
| LR in `sendto` | 38.95% |
| LR in `recvmsg` | 18.83% |
| PC in `memset` | 0.71% |

PC and LR are different views of the same samples, not percentages to add
together. The timer includes process kernel CPU, but signals are delivered in
user space: these are **system-call caller attributions, not kernel call stacks**.
They do not identify an internal UDP, routing, checksum or conntrack function.

Call counts: recvmsg 571,813; sendmsg 285,672; sendto 285,680; poll 18,249.
This is approximately two receives and two sends per echoed packet, with one
poll per 16 packets. Empty receive attempts are not a major component here.

Probe calibration, identical CPU placement:

| Version | Mbps |
| --- | ---: |
| Production, before | 138.75 |
| Call counters only | 137.48 |
| Counters + sampling | 137.11 |
| Production, after | 138.31 |

Total observed probe disturbance was approximately 1%. The diagnostic binary
also passed all 28 existing tests under QEMU, including real Mihomo TCP/UDP.

## Controlled checks

- Scheduling: unrestricted placement gave 130.00/133.99 Mbps; separate cores
  gave 136.48/139.91 Mbps. Placement helps modestly, not by a factor of two.
- Windows 16/32/64: 136.53/141.77/140.93 Mbps, with no added UDP buffer errors.
  Window 128 gave 140.25 Mbps but added 54 receive-buffer errors. Increasing
  the window did not improve throughput and eventually introduced loss.
- Conntrack: temporary CT-notrack rules matched only loopback UDP source or
  destination port 41100, the dedicated echo service. Both OUTPUT and
  PREROUTING counters confirmed matching. Default gave 139.75/141.22 Mbps;
  bypassing this leg gave 134.93/133.79 Mbps. No benefit was demonstrated;
  this partial-leg test, including extra rule overhead, does not prove that
  conntrack is free elsewhere. All four rules were removed afterwards.

The initial direct-echo control gave 242.52 Mbps, versus 129.84 Mbps through
SOCKS. The proxy path doubles the number of UDP transmissions in this loopback
setup. It also adds a single-worker bottleneck. This is not an Internet link
benchmark: NIC interrupt placement and packet paths differ on a real exit.

User-side parsing/copying optimizations alone cannot remove the measured kernel
cost. The next useful experiment is reducing send-path/per-packet overhead,
with an A/B prototype, rather than promising gains from larger buffers or flags.
Kernel-internal function attribution would require a tracing-capable kernel.

## Reproduce the optional sampler

Requires Zig 0.13.0 on the computer; the router needs no installed profiler.
Compile production objects with wrapper names, then link the probe without those
macros. Only the probe uses the ARMv7 CPU model needed for lock-free counters;
the production objects and linked libc retain the original portable target.

```sh
root=$PWD
soft=+soft_float-neon-vfp2-vfp3-vfp4-fp_armv8-fpregs
mkdir -p build/profile-obj
(
  cd build/profile-obj
  zig cc -target arm-linux-musleabi -mcpu="generic+v7a$soft" \
    -Os -g -pthread -std=c99 -Wno-unknown-pragmas \
    -Drecvmsg=__wrap_recvmsg -Dsendmsg=__wrap_sendmsg \
    -Dsendto=__wrap_sendto -Dpoll=__wrap_poll -c \
    "$root/sockssrv.c" "$root/server.c" "$root/udp.c" \
    "$root/sblist.c" "$root/sblist_delete.c"
)
zig cc -target arm-linux-musleabi -mcpu="cortex_a7$soft" \
  -Os -g -fno-lto -std=c11 -c tests/profile_cpu.c \
  -o build/profile-obj/profile_cpu.o
zig cc -target arm-linux-musleabi -mcpu="generic+v7a$soft" \
  -Os -g -static -pthread build/profile-obj/*.o \
  -o build/microsocks-armv7-profile
```

In a private temporary router directory, start the helper echo server and this
loopback-only diagnostic proxy. Do not expose an unauthenticated benchmark proxy:

```sh
./udp_probe-armv7 echo 41100 &
echo_pid=$!
MICROSOCKS_PROFILE_OUT=cpu-samples.bin \
  ./microsocks-armv7-profile -q -i 127.0.0.1 -p 41082 &
pid=$!
taskset -p 0x4 "$echo_pid"
taskset -p 0x8 "$pid"
sleep 1
taskset 0x2 ./udp_probe-armv7 socks 41082 41100 1200 20 32 "$pid"
kill -USR1 "$pid"  # Stop sampling and write one snapshot.
sleep 1
kill "$pid" "$echo_pid"
```

Copy `cpu-samples.bin` back to the computer and decode it with the matching,
unstripped executable:

```sh
python3 tests/read_profile.py build/microsocks-armv7-profile cpu-samples.bin
```

For CPU accounting, snapshot `/proc/PID/stat`, `/proc/stat`, `/proc/softirqs` and
`/proc/net/snmp` immediately before/after an uninstrumented benchmark. The raw
results from this run are retained in `build/router-profile-*.txt` and
`build/router-cpu-samples.bin`. Temporary router processes and firewall probes
were removed; existing services and persistent configuration were untouched.
