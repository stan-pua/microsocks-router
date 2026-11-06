#!/usr/bin/env python3
"""Compare actual one-way iperf UDP receivers through direct and SOCKS paths."""
import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--proxy-host", help="Proxy address if different from --host")
    parser.add_argument("--direct-port", type=int, default=52011)
    parser.add_argument("--target-port", type=int, default=52012)
    parser.add_argument("--proxy", action="append", default=[], metavar="NAME=PORT")
    parser.add_argument("--no-direct", action="store_true")
    parser.add_argument("--stats-ssh", help="Optional SSH alias for router CPU counters")
    parser.add_argument("--pid-file", action="append", default=[], metavar="NAME=PATH")
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--rate", default="200M")
    parser.add_argument("--length", type=int, default=1200)
    parser.add_argument("--socket-buffer", help="Matched iperf -w buffer size on both ends")
    parser.add_argument("--time", type=int, default=3)
    parser.add_argument("--omit", type=int, default=0, help="Warm-up seconds excluded by iperf")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--direction", choices=["upload", "download", "both"], default="both")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--check", help="Fail if this path misses the requested performance")
    parser.add_argument("--min-mbps", type=float, default=0)
    parser.add_argument("--max-loss", type=float, default=100)
    args = parser.parse_args()
    paths = ([] if args.no_direct else [("direct", None)]) + [
        (name, int(port)) for name, port in (item.split("=", 1) for item in args.proxy)]
    pid_files = dict(item.split("=", 1) for item in args.pid_file)
    if not paths or (pid_files and not args.stats_ssh):
        parser.error("need a test path and --stats-ssh for --pid-file")
    if args.check and args.check not in dict(paths):
        parser.error("--check must name an existing path")
    if args.time < 1 or args.omit < 0 or args.repeat < 1 or not 16 <= args.length <= 65000:
        parser.error("invalid duration, repetition count or UDP payload length")
    directions = ["upload", "download"] if args.direction == "both" else [args.direction]
    runs = []
    failed = False
    for repeat in range(args.repeat):
        for direction in directions:
            for name, port in paths[::1 if repeat % 2 == 0 else -1]:
                env = os.environ.copy()
                env["LD_PRELOAD"] = str(args.library.resolve())
                env.pop("SOCKS_BENCH_HOST", None)
                env.pop("SOCKS_BENCH_PORT", None)
                if port:
                    env.update(SOCKS_BENCH_HOST=args.proxy_host or args.host, SOCKS_BENCH_PORT=str(port),
                               SOCKS_BENCH_TARGET_PORT=str(args.target_port))
                cmd = ["iperf3", "-6", "-c", args.host, "-p",
                       str(args.target_port if port else args.direct_port), "-u", "-b", args.rate,
                       "-l", str(args.length), "-t", str(args.time), "-J"]
                if args.omit:
                    cmd.extend(["-O", str(args.omit)])
                if args.socket_buffer:
                    cmd.extend(["-w", args.socket_buffer])
                if direction == "download":
                    cmd.append("-R")
                before = counters(args.stats_ssh, pid_files[name]) if name in pid_files else None
                result = subprocess.run(cmd, env=env, capture_output=True, text=True,
                                        timeout=args.time + args.omit + 15)
                after = counters(args.stats_ssh, pid_files[name]) if before else None
                report = json.loads(result.stdout)
                if result.returncode or report.get("error"):
                    raise RuntimeError(f"{name}/{direction}: {report.get('error') or result.stderr}")
                received = report["end"]["sum_received"]
                mbps = received["bits_per_second"] / 1e6
                loss = received["lost_percent"]
                passed = mbps >= args.min_mbps and loss <= args.max_loss
                failed |= name == args.check and not passed
                row = dict(path=name, direction=direction, repeat=repeat, mbps=mbps,
                           loss_percent=loss, iperf=report)
                cpu = ""
                if before and after:
                    elapsed = after["time"] - before["time"]
                    row["proxy_cpu_percent"] = (after["ticks"] - before["ticks"]) / elapsed
                    row["udp_send_errors"] = after["send_errors"] - before["send_errors"]
                    row["udp_receive_errors"] = after["receive_errors"] - before["receive_errors"]
                    row["udp4_receive_errors"] = after["receive_errors_v4"] - before["receive_errors_v4"]
                    row["udp6_receive_errors"] = after["receive_errors_v6"] - before["receive_errors_v6"]
                    cpu = (f" proxy CPU {row['proxy_cpu_percent']:.1f}%"
                           f" RX drops {row['udp_receive_errors']}")
                runs.append(row)
                print(f"{repeat + 1} {name:12} {direction:8} {mbps:8.2f} Mbps "
                      f"{loss:7.3f}% loss{cpu}", flush=True)
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(json.dumps(dict(host=args.host, rate=args.rate,
                    payload=args.length, omit=args.omit, socket_buffer=args.socket_buffer,
                    runs=runs), indent=2) + "\n")
    return int(failed)


def counters(host, path):
    command = (f"p=; read p <{shlex.quote(path)} || test -n \"$p\"; "
               "case $p in ''|*[!0-9]*) exit 1;; esac; "
               "awk '{print FILENAME, $0}' /proc/$p/stat /proc/net/snmp6 /proc/net/snmp")
    result = subprocess.run(["ssh", host, command], capture_output=True, text=True,
                            timeout=10, check=True)
    values = {"time": time.monotonic(), "receive_errors_v4": 0, "receive_errors_v6": 0}
    udp_fields = []
    for line in result.stdout.splitlines():
        if line.startswith("/proc/net/snmp6 Udp6SndbufErrors "):
            values["send_errors"] = int(line.split()[-1])
        elif line.startswith("/proc/net/snmp6 Udp6RcvbufErrors "):
            values["receive_errors_v6"] = int(line.split()[-1])
        elif line.startswith("/proc/net/snmp Udp: "):
            fields = line.split()[2:]
            if fields[0].isdigit():
                values["receive_errors_v4"] = int(dict(zip(udp_fields, fields))["RcvbufErrors"])
            else:
                udp_fields = fields
        elif line.startswith("/proc/") and ") " in line:
            stat = line.rsplit(") ", 1)[1].split()
            # Linux exposes process CPU time in USER_HZ (100 ticks/second).
            values["ticks"] = int(stat[11]) + int(stat[12])
    values["receive_errors"] = values["receive_errors_v4"] + values["receive_errors_v6"]
    return values


if __name__ == "__main__":
    sys.exit(main())
