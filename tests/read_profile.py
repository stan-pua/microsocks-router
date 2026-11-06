#!/usr/bin/env python3
"""Decode the optional ARM sampler output using LLVM's offline symbolizer."""
import collections
import struct
import subprocess
import sys

binary, path = sys.argv[1:]
with open(path, "rb") as file:
    data = file.read()
magic, base, stride, bins, *calls = struct.unpack_from("<8I", data)
assert magic == 0x50524331 and len(data) == 32 + 8 * bins + 8
print(dict(zip(("recvmsg", "sendmsg", "sendto", "poll"), calls)))
for kind, offset in (("PC", 32), ("LR", 32 + bins * 4)):
    counts = struct.unpack_from(f"<{bins}I", data, offset)
    occupied = [(base + i * stride, count) for i, count in enumerate(counts) if count]
    outside = struct.unpack_from("<2I", data, 32 + bins * 8)[kind == "LR"]
    total = sum(counts) + outside
    addresses = [hex(address) for address, _ in occupied]
    result = subprocess.run(
        ["llvm-addr2line", "-f", "-e", binary], input="\n".join(addresses) + "\n",
        text=True, capture_output=True, check=True,
    ).stdout.splitlines()
    functions = collections.Counter()
    for (_, count), name in zip(occupied, result[::2]):
        functions[name] += count
    print(f"\n{kind}: {total} samples, {outside} outside executable")
    for name, count in functions.most_common(15):
        print(f"{count:5} {100 * count / total:6.2f}% {name}")
