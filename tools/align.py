"""Align RAW/SB/ESB captures on a known bit pattern and print what follows it.

  python align.py <logfile> [--sync 57133335] [--before 24] [--after 26]

Each capture is rebuilt as on-air bits: the 2/3-byte match pattern (p=....) followed by the 32
captured bytes. Every occurrence of the sync pattern (at any bit offset) is printed with the bits
before it (preamble view) and the bytes after it.
"""
import argparse
import collections
import re


def bits_of(hexstr):
    return "".join(f"{int(hexstr[i:i + 2], 16):08b}" for i in range(0, len(hexstr), 2))


def to_hex(bits):
    bits = bits[: len(bits) // 8 * 8]
    return "".join(f"{int(bits[i:i + 8], 2):02X}" for i in range(0, len(bits), 8))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--sync", default="57133335")
    ap.add_argument("--before", type=int, default=24, help="bits to show before the sync")
    ap.add_argument("--after", type=int, default=26, help="bytes to show after the sync")
    a = ap.parse_args()

    sync = bits_of(a.sync)
    rows = []
    for line in open(a.log, encoding="utf-8", errors="replace"):
        f = line.split()
        if len(f) < 3 or f[1] not in ("RAW", "SB", "ESB"):
            continue
        t = float(f[0])
        kv = dict(x.split("=", 1) for x in f[2:] if "=" in x)
        pat = kv.get("p", "")
        data = kv.get("raw") or (f[-1] if f[1] == "RAW" else None)
        if not data or not re.fullmatch(r"[0-9A-F]+", data):
            continue
        stream = bits_of(pat) + bits_of(data)
        i = stream.find(sync)
        while i >= 0:
            pre = stream[max(0, i - a.before):i]
            post = stream[i + len(sync):]
            rows.append((t, kv.get("ch"), kv.get("r"), pat, i - len(bits_of(pat)), pre, to_hex(post)[: 2 * a.after], len(post)))
            i = stream.find(sync, i + 1)

    print(f"{len(rows)} occurrences of {a.sync}")
    print(f"{'t':>8} {'ch':>3} {'rssi':>5} {'pat':>6} {'off':>4} {'bits before':>{a.before}}  after sync")
    for t, ch, r, pat, off, pre, post, n in rows:
        print(f"{t:8.3f} {ch:>3} {r:>5} {pat:>6} {off:>4} {pre:>{a.before}}  {post}")

    # byte-wise variability after the sync
    posts = [r[6] for r in rows]
    if posts:
        width = max(len(p) for p in posts) // 2
        print("\nbyte#  distinct  most common")
        for k in range(width):
            vals = collections.Counter(p[2 * k:2 * k + 2] for p in posts if len(p) >= 2 * k + 2)
            print(f"{k:5d}  {len(vals):8d}  {vals.most_common(4)}")


if __name__ == "__main__":
    main()
