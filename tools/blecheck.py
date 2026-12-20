import collections, sys
P = 0x00065B
def crc24(bits, init):
    c = init
    for b in bits:
        t = c ^ (b << 23)
        c = (((t << 1) ^ P) if t & 0x800000 else (t << 1)) & 0xFFFFFF
    return c
def unwind(bits, final):              # run the CRC LFSR backwards -> init
    c = final
    for b in reversed(bits):
        t = (((c ^ P) >> 1) | 0x800000) if c & 1 else (c >> 1)
        c = t ^ (b << 23)
    return c
rows = [l.split() for l in open(sys.argv[1]) if l.strip()]
pk = [[int(x) for x in r[0]] for r in rows]
grp = [r[1] for r in rows]
# 1) pair test (whitening + init cancel inside a channel group)
ok = bad = 0
first = {}
for b, g in zip(pk, grp):
    if g not in first: first[g] = b; continue
    a = first[g]
    d = [x ^ y for x, y in zip(a[32:48], b[32:48])]
    lhs = crc24(d, 0)
    rhs = int("".join(map(str, a[48:72])), 2) ^ int("".join(map(str, b[48:72])), 2)
    ok += lhs == rhs; bad += lhs != rhs
print(f"CRC-24 0x65B, PDU = 16 bits after AA, CRC = next 24 bits: {ok} pairs fit, {bad} don't")
# 2) required init per packet assuming NO whitening
inits = collections.Counter()
for b in pk:
    inits[unwind(b[32:48], int("".join(map(str, b[48:72])), 2))] += 1
print("init if unwhitened:", [f"{k:06X}x{v}" for k, v in inits.most_common(6)])
