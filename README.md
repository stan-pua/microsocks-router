MicroSocks Router - lightweight TCP/UDP SOCKS5 server.
====================================================

Router-focused fork of [rofl0r/microsocks](https://github.com/rofl0r/microsocks),
with UDP ASSOCIATE and compact static ARMv7 and 64-bit ARM (aarch64) builds. To run it
on a UniFi gateway, see [examples/unifi](examples/unifi/README.md). The upstream MIT license and
copyright notice are preserved in [COPYING](COPYING).

a SOCKS5 service that you can run on your remote boxes to tunnel connections
through them, if for some reason SSH doesn't cut it for you.

It's very lightweight, and very light on resources too:

for every client, a thread with a low stack size is spawned.
the main process basically doesn't consume any resources at all.

the only limits are the amount of file descriptors and the RAM.

It's also designed to be robust: it handles resource exhaustion
gracefully by simply denying new connections, instead of calling abort()
as most other programs do these days.

another plus is ease-of-use: no config file necessary, everything can be
done from the command line and doesn't even need any parameters for quick
setup.

History
-------

This is the successor of "rocksocks5", and it was written with
different goals in mind:

- prefer usage of standard libc functions over homegrown ones
- no artificial limits
- do not aim for minimal binary size, but for minimal source code size,
  and maximal readability, reusability, and extensibility.

as a result of that, ipv4, dns, and ipv6 is supported out of the box
and can use the same code, while rocksocks5 has several compile time
defines to bring down the size of the resulting binary to extreme values
like 10 KB static linked when only ipv4 support is enabled.

still, if optimized for size, *this* program when static linked against musl
libc is not even 50 KB. that's easily usable even on the cheapest routers.

compilation/installation
------------------------

    make && sudo make install

GitHub Actions builds on every push and can also be started manually from
**Actions → Build → Run workflow**. Successful runs publish two artifacts:

- `microsocks-router-armv7-musleabi`: a stripped static ARMv7 soft-float executable
- `microsocks-router-aarch64-musl`: a stripped static 64-bit ARM executable and the
  UniFi boot script

Each has a `SHA256SUMS` file. After downloading and extracting one, verify it with
`sha256sum --check SHA256SUMS`. Build tools are pinned to Zig 0.13.0; GitHub Actions
are pinned to commit hashes.

if you want to override variables used in the Makefile, such as CC, CFLAGS, LDFLAGS,
prefix: do so in config.mak:

    printf 'CC=i686-musl-linux-gcc\nprefix=/usr\n' > config.mak
    make

command line options
--------------------

    microsocks -1 -L -N -q -c max -t timeout -i listenip -p port -U min-max -D resolver -u user -P passw -b bindaddr -w wl

```
all arguments are optional.
by default listenip is 0.0.0.0 and port 1080.

-q disables logging.
-b specifies which ip outgoing connections are bound to
-t timeout is specified in seconds, default 0.
   if timeout is set to 0, block until the OS signals activity.
-w allows to specify a comma-separated whitelist of ip addresses,
   that may use the proxy without user/pass authentication.
   e.g. -w 127.0.0.1,192.168.1.1,::1 or just -w 10.0.0.1
   to allow access ONLY to those ips, choose impossible to guess user/pw combo.
-1 activates auth_once mode: once a specific ip address
   authed successfully with user/pass, it is added to a whitelist
   and may use the proxy without auth.
   this is handy for programs like firefox that don't support
   user/pass auth. for it to work you'd basically make one connection
   with another program that supports it, and then you can use firefox too.
-U, -D, -L, -N and -c are described under "Running on a router" below.
```

for example, authenticate once using curl:

    curl --socks5 user:password@listenip:port anyurl


Supported SOCKS5 Features
-------------------------
- authentication: none, password, one-time
- IPv4, IPv6, DNS
- TCP CONNECT and UDP ASSOCIATE
- UDP fragmentation is not supported; packets with nonzero FRAG are dropped

Running on a router
-------------------

Run the server on the router (TCP and UDP are enabled together):

    ./microsocks -i 0.0.0.0 -p 1080 -u router -P 'change-me'

No extra runtime dependencies are required beyond libc and pthreads. For UniFi
gateways, there is a [boot script and guide](examples/unifi/README.md).

Each UDP association gets a UDP port on the same local IP as its TCP control
connection. By default the OS chooses an ephemeral port. Use `-U 50181-50380`
to restrict client-facing relay ports to that inclusive range. Busy ports are
skipped; when all are busy, new associations fail rather than binding outside
the range. Outbound UDP sockets are unaffected.

Allow these UDP ports from the client network if the router's
input firewall is restrictive; opening only UDP 1080 is not sufficient. Direct
client-to-router access is supported, not forwarding only TCP 1080 through NAT.

UDP packets must come from the TCP client's IP. A nonzero source port in the
ASSOCIATE request is enforced; otherwise the first valid forwarded datagram pins
the source port. The relay closes when the TCP control connection closes or the
`-t` idle timeout expires. Only replies from contacted IP:port endpoints are
forwarded, with the 256 most recently used endpoints retained per association.
UDP buffers are heap-allocated to preserve the small musl thread stack.

Unless `-q` is given, each association is logged when it starts (client and
relay port), for each new destination (the first 64 per association), when it
fails to start, and when it ends, with the reason and the packet and byte counts
in each direction:

    client[5] 192.168.1.20: udp associate, relay 192.168.1.1:40007
    client[5] 192.168.1.20: udp to 142.250.82.127:19302
    client[5] 192.168.1.20: udp closed after 120s (client closed the control connection), sent 2 packets/40 bytes, received 2 packets/64 bytes

Without `-t`, an association whose client disappears without closing the TCP
control connection (sleep, network change) stays open until microsocks restarts.

### Protecting the router and the LAN (`-L`, `-N`)

Use one of these on a router. Without them, clients can reach everything the router
can, including services that only listen on its loopback address and trust every
connection. That includes web pages in a proxied browser, because a hostname can
resolve to `127.0.0.1` on the router.

| Destination | none | `-L` | `-N` |
| --- | --- | --- | --- |
| Internet | yes | yes | yes |
| LAN devices, other VLANs | yes | yes | no |
| The router: loopback and all its own addresses | yes | no | no |

`-L` suits a network whose devices can reach each other anyway. Use `-N` if the
firewall keeps some networks apart: the router can reach all of them, so with `-L`
the proxy bypasses that separation. `-N` wins if both are given.

The check runs on the resolved address that is then used, for TCP and UDP. Multicast
is always refused. The `-D` resolver stays reachable.

### Connection limits

Each client address can have 512 connections open, UDP associations included, so one
device can't use up the proxy for everyone. This works with and without a password.
`-c` changes the limit; `-c 0` removes it. A client has 15 seconds to log in and send
its request, and a wrong password is answered after one second.

### DNS redirect (`-D`)

`-D resolver` sends DNS that goes through the proxy, UDP and TCP to port 53, to
`resolver` (for example the router's own DNS) instead of the server the client
asked. This helps when clients use a DNS server the proxy can't reach, such as
one that only exists inside a VPN tunnel on the client:

    microsocks -i 192.168.1.1 -p 1081 -U 40000-40999 -D 192.168.1.1

UDP answers are labeled with the server the client asked, so the client's
resolver accepts them. Answers are matched to queries by DNS transaction id;
the last 64 queries of each association are tracked, and an answer with an
unknown id is labeled with the most recent server. TCP to port 53 is connected
to the resolver directly. Log lines show the redirect:

    client[5] 192.168.1.20: udp to 10.64.0.1:53, dns redirected to 192.168.1.1:53
    client[7] 192.168.1.20: connected to 10.64.0.1:53, dns redirected to 192.168.1.1:53

All traffic to port 53 is treated as DNS, including DNS over TCP. DNS over TLS
(853) and DNS over HTTPS (443) are not affected.

### Static ARM binaries

For a static ARMv7 binary, use a musl cross-compiler (adjust its name to your SDK):

    make clean
    make CC=arm-linux-musleabi-gcc CFLAGS='-Os -march=armv7-a -mfloat-abi=soft -std=c99 -Wall' LDFLAGS=-static

This soft-float build does not require an FPU or a particular dynamic loader.
For a hard-float SDK, use `arm-linux-musleabihf-gcc` and its matching CPU/FPU flags.
Alternatively, with Zig 0.13.0 installed, `make arm` creates
`build/microsocks-armv7-musleabi`, a static ARMv7 soft-float executable, and
`make aarch64` creates `build/microsocks-aarch64-musl` for 64-bit ARM.
See [tests/router-results.md](tests/router-results.md) for real-router validation
and benchmark commands. `make arm-probe` builds its test helper (loopback by default).
The [CPU profiling report](tests/router-profile.md) explains the loopback
bottleneck and provides an optional diagnostic sampler.
See [the first UDP A/B results](tests/router-ab.md) for the earlier loopback
and echo experiments.
See [direct iperf3 and SOCKS TCP results](tests/router-iperf.md) for two-endpoint
link measurements and the correction to the earlier UDP echo interpretation.
The [UDP backpressure report](tests/router-udp-optimization.md) has the latest
ARM artifact, actual UDP receiver measurements and reproduction commands.

Connecting with Mihomo
----------------------

[Mihomo](https://github.com/MetaCubeX/mihomo) (formerly Clash.Meta) is a client that
sends traffic to proxies by rule. Use a SOCKS5 node with `udp: true`; see
[examples/mihomo.yaml](examples/mihomo.yaml). Replace the router address and
credentials in the example.

Tests
-----

Tests require Python 3 and use only local loopback echo servers:

    make test
    MIHOMO_BIN=mihomo make test
    make test-backpressure

The second command also tests authenticated TCP/UDP through a real Mihomo
process using an isolated temporary config. Without `MIHOMO_BIN`, those two
tests are skipped. To test a cross-built static binary with QEMU:

    MICROSOCKS_RUNNER=qemu-arm-static python3 tests/test_socks.py build/microsocks-armv7-musleabi
    MICROSOCKS_RUNNER=qemu-aarch64-static python3 tests/test_socks.py build/microsocks-aarch64-musl

`make test-backpressure` runs three focused tests with forced partial sends and
`EAGAIN`; its fault injector is never linked into the regular executable.

Troubleshooting
---------------

The default thread stack is 64 KB, including on musl/ARM (32 KB on OpenBSD), to leave
room for DNS lookups. If you experience segfaults, try a larger stack, for example
`make clean && make CPPFLAGS=-DTHREAD_STACK_SIZE=131072`.

if this fixes your issue please file a pull request.

microsocks uses the smallest safe thread stack size to minimize overall memory
usage.
