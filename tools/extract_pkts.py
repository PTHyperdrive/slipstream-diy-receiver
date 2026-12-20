"""Extract distinct packets (as bit strings starting at the sync word) from sniffer logs.

  python extract_pkts.py <log> [<log> ...] [--sync 57133335] [--bits 80] > pkts.txt
"""
import argparse
import collections
import re
import sys


def bits_of(h):
    return "".join(f"{int(h[i:i + 2], 16):08b}" for i in range(0, len(h), 2))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("logs", nargs="+")
    ap.add_argument("--sync", default="57133335")
    ap.add_argument("--bits", type=int, default=80)
    ap.add_argument("--min-count", type=int, default=1)
    a = ap.parse_args()
    sync = bits_of(a.sync)
    seen = collections.Counter()
    chans = collections.defaultdict(set)
    for path in a.logs:
        for line in open(path, encoding="utf-8", errors="replace"):
            f = line.split()
            if len(f) < 3 or f[1] not in ("RAW", "SB", "ESB"):
                continue
            kv = dict(x.split("=", 1) for x in f[2:] if "=" in x)
            data = kv.get("raw") or (f[-1] if f[1] == "RAW" else None)
            if not data or not re.fullmatch(r"[0-9A-F]+", data):
                continue
            stream = bits_of(kv.get("p", "")) + bits_of(data)
            i = stream.find(sync)
            if i >= 0 and len(stream) - i >= a.bits:
                pk = stream[i:i + a.bits]
                seen[pk] += 1
                chans[pk].add(kv.get("ch"))
    for pk, n in seen.most_common():
        if n >= a.min_count:
            print(pk, n, ",".join(sorted(chans[pk], key=lambda c: int(c))))


if __name__ == "__main__":
    main()
