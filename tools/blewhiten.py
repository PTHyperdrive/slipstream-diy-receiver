import collections, sys
P = 0x00065B
def unwind(bits, final):
    c = final
    for b in reversed(bits):
        t = (((c ^ P) >> 1) | 0x800000) if c & 1 else (c >> 1)
        c = t ^ (b << 23)
    return c
def wseq(state, n, taps):              # BLE whitening (Galois form), bit0 = output
    out = []
    for _ in range(n):
        o = state & 1
        out.append(o)
        if o: state ^= taps
        state >>= 1
    return out
rows = [l.split() for l in open(sys.argv[1]) if l.strip()]
pk = [([int(x) for x in r[0]], r[2] if len(r) > 2 else "?") for r in rows]
for taps, name in ((0x88, "x^7+x^4+1"), (0x48, "reciprocal")):
    cand = []
    for bits, ch in pk:
        s = {}
        for st in range(1, 128):
            w = wseq(st, 40, taps)
            d = [b ^ x for b, x in zip(bits[32:72], w)]
            s.setdefault(unwind(d[:16], int("".join(map(str, d[16:40])), 2)), st)
        cand.append((s, ch))
    allc = collections.Counter(k for s, _ in cand for k in s)
    best = allc.most_common(3)
    print(name, "best common inits:", [(f"{k:06X}", n) for k, n in best], "of", len(pk))
    if best and best[0][1] > len(pk) // 2:
        init = best[0][0]
        print("  init", f"{init:06X}")
        for (s, ch), (bits, _) in zip(cand, pk):
            st = s.get(init)
            if st is None: continue
            w = wseq(st, 40, taps)
            d = [b ^ x for b, x in zip(bits[32:72], w)]
            pdu = int("".join(map(str, d[:16])), 2)
            print(f"    ch {ch:>6}  whiten-state {st:3d} (0b{st:07b})  PDU(on-air order) {pdu:016b}")

print("\n--- gauge comparison (LSB-first byte view, as BLE would define it) ---")
taps = 0x88
cand = []
for bits, ch in pk:
    s = collections.defaultdict(list)
    for st in range(1, 128):
        w = wseq(st, 40, taps)
        d = [b ^ x for b, x in zip(bits[32:72], w)]
        s[unwind(d[:16], int("".join(map(str, d[16:40])), 2))].append(st)
    cand.append((s, ch, bits))
allc = collections.Counter(k for s, _, _ in cand for k in s)
for init, n in allc.most_common(3):
    sts, pdus = [], collections.Counter()
    for s, ch, bits in cand:
        if init not in s: continue
        st = s[init][0]
        w = wseq(st, 40, taps)
        d = [b ^ x for b, x in zip(bits[32:72], w)]
        b0 = sum(d[i] << i for i in range(8)); b1 = sum(d[8 + i] << i for i in range(8))
        pdus[f"{b0:02X} {b1:02X}"] += 1
        sts.append((ch, st))
    # BLE: state = IV with bit 6 = 1 -> channel index = IV & 0x3F
    print(f"init {init:06X} fits {n}: PDU bytes {dict(pdus)}")
    print("   ch -> whiten state (IV&0x3F if bit6):", ", ".join(f"{c}:{st}{'(ci=%d)' % (st & 0x3F) if st & 0x40 else ''}" for c, st in sorted(set(sts), key=lambda x: int(x[0].split(',')[0]))))
