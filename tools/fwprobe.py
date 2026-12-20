"""Quick static probe of a Cortex-M firmware image (no execution).

  python fwprobe.py <image.bin>

Reports: vector table, the link base that best explains absolute pointers into the image,
SVC numbers used (Nordic SoftDevice calls are SVC 0x60-0xFF), notable strings, and
occurrences of interesting byte patterns.
"""
import collections
import re
import struct
import sys

b = open(sys.argv[1], "rb").read()
n = len(b)
vec = struct.unpack("<16I", b[:64])
print(f"size {n} bytes; SP={vec[0]:#010x} Reset={vec[1]:#010x} NMI={vec[2]:#010x} HardFault={vec[3]:#010x}")

# 1) link base: count 32-bit little-endian words that point at a printable string start for base B
strings = {m.start() for m in re.finditer(rb"[\x20-\x7e]{6,}\x00", b)}
best = []
for base in range(0x0, 0x40000 + 1, 0x1000):
    hits = 0
    for off in range(0, n - 3, 4):
        v = struct.unpack_from("<I", b, off)[0]
        if base <= v < base + n and (v - base) in strings:
            hits += 1
    best.append((hits, base))
best.sort(reverse=True)
print("link base candidates (string-pointer hits):", ", ".join(f"{bs:#07x}:{h}" for h, bs in best[:5]))
base = best[0][1]
code_ptrs = sum(1 for v in vec[1:16] if v and base <= (v & ~1) < base + n)
print(f"chosen base {base:#07x}; vector entries inside image: {code_ptrs}/15")

# 2) SVC usage (Thumb: imm8 0xDF) - count by immediate
svc = collections.Counter()
for off in range(0, n - 1, 2):
    if b[off + 1] == 0xDF:
        svc[b[off]] += 1
sd = {k: v for k, v in svc.items() if k >= 0x60}
print(f"SVC immediates >= 0x60 (SoftDevice API): {len(sd)} distinct, {sum(sd.values())} sites;"
      f" sample: {', '.join(f'{k:#x}x{v}' for k, v in sorted(sd.items())[:16])}")

# 3) strings
ss = [m.group().decode() for m in re.finditer(rb"[\x20-\x7e]{5,}", b)]
print(f"{len(ss)} strings; interesting:")
for s in ss:
    if re.search(r"(?i)nrf|sdk|softdevice|ble|corsair|slipstream|cerebro|bragi|pair|dfu|boot|usb|hid|version|crypto|aes|ecb|ccm|key|err|assert|\.c\b", s):
        print("   ", s[:100])

# 4) patterns
pats = {
    "11:22:33:44:55:66 (LE)": bytes.fromhex("665544332211"),
    "11:22:33:44:55:66 (BE)": bytes.fromhex("112233445566"),
    "AA 0x2B33323A (LE)": bytes.fromhex("3a32332b"),
    "BLE adv AA 0x8E89BED6 (LE)": bytes.fromhex("d6be898e"),
    "CRC poly 0x65B (LE u32)": bytes.fromhex("5b060000"),
    "VID 1B1C (LE)": bytes.fromhex("1c1b"),
}
for name, p in pats.items():
    offs = [m.start() for m in re.finditer(re.escape(p), b)]
    print(f"  {name:28s} {len(offs)} hit(s) {[hex(base + o) for o in offs[:6]]}")
