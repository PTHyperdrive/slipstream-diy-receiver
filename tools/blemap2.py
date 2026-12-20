OFF = 34
import collections, sys
P = 0x00065B
def unwind(bits, final):
    c = final
    for b in reversed(bits):
        t = (((c ^ P) >> 1) | 0x800000) if c & 1 else (c >> 1)
        c = t ^ (b << 23)
    return c
def wseq(iv, n):
    st, out = iv, []
    for _ in range(n):
        o = st & 1; out.append(o)
        if o: st ^= 0x88
        st >>= 1
    return out
def ble_ci(T):
    if T == 2: return 37
    if T == 26: return 38
    if T == 80: return 39
    if T % 2: return None
    if 4 <= T <= 24: return (T - 4) // 2
    if 28 <= T <= 78: return 11 + (T - 28) // 2
    return None
maps = {
    "BLE ci|0x40":  lambda T: None if ble_ci(T) is None else 0x40 | ble_ci(T),
    "T|0x40":       lambda T: 0x40 | (T & 0x3F),
    "T (7bit)":     lambda T: T & 0x7F,
    "(T-3)|0x40":   lambda T: 0x40 | ((T - 3) & 0x3F),
    "(T-3) 7bit":   lambda T: (T - 3) & 0x7F,
    "(T-2)|0x40":   lambda T: 0x40 | ((T - 2) & 0x3F),
    "T/2|0x40":     lambda T: None if T % 2 else 0x40 | ((T // 2) & 0x3F),
    "(T-2)/2|0x40": lambda T: None if T % 2 else 0x40 | (((T - 2) // 2) & 0x3F),
}
rows = [l.split() for l in open(sys.argv[1]) if l.strip()]
pk = [([int(x) for x in r[0]], [int(c) for c in r[2].split(",")]) for r in rows]
for name, f in maps.items():
    per = []
    for bits, chs in pk:
        opts = {}
        for T in {t for c in chs for t in (c - 1, c, c + 1)}:
            iv = f(T)
            if iv is None: continue
            d = [b ^ x for b, x in zip(bits[OFF:OFF+40], wseq(iv, 40))]
            opts.setdefault(unwind(d[:16], int("".join(map(str, d[16:40])), 2)), []).append(T)
        per.append(opts)
    cnt = collections.Counter(k for o in per for k in o)
    best, n = cnt.most_common(1)[0] if cnt else (None, 0)
    print(f"{name:14s} best CRCINIT {best if best is None else format(best,'06X')} fits {n}/{len(pk)}")
    if n >= len(pk) - 6:
        for (bits, chs), o in zip(pk, per):
            if best in o:
                d = [b ^ x for b, x in zip(bits[OFF:OFF+40], wseq(f(o[best][0]), 40))]
                b0 = sum(d[i] << i for i in range(8)); b1 = sum(d[8 + i] << i for i in range(8))
                print(f"     captured {','.join(map(str,chs)):>6} -> true ch {o[best]}  PDU {b0:02X} {b1:02X}")
