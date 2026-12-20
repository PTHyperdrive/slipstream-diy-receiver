"""Group packets by their per-channel constant bits and emit pairs for crcsearch (diff within group)."""
import collections, sys
rows = [l.split() for l in open(sys.argv[1]) if l.strip()]
groups = collections.defaultdict(list)
for r in rows:
    b = r[0]
    B0 = int(b[32:40], 2); B1 = b[40:48]; B4 = b[64:72]
    key = (B0 & 0x33, B1, B4)
    groups[key].append(b)
multi = {k: v for k, v in groups.items() if len(v) > 1}
print(f"{len(groups)} groups, {len(multi)} with >1 packet", file=sys.stderr)
for k, v in multi.items():
    for b in v:
        print(b, f"{k[0]:02X}{int(k[1],2):02X}{int(k[2],2):02X}")
