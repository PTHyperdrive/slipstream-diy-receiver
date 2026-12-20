import collections, sys
P = 0x00065B
def unwind(bits, final):
    c = final
    for b in reversed(bits):
        t = (((c ^ P) >> 1) | 0x800000) if c & 1 else (c >> 1)
        c = t ^ (b << 23)
    return c
def wseq(iv, n):                      # nRF52 DATAWHITEIV convention, x^7+x^4+1
    st, out = iv, []
    for _ in range(n):
        o = st & 1; out.append(o)
        if o: st ^= 0x88
        st >>= 1
    return out
rows = [l.split() for l in open(sys.argv[1]) if l.strip()]
pk = [([int(x) for x in r[0]], r[2] if len(r) > 2 else "?") for r in rows]
cand = []
for bits, ch in pk:
    s = collections.defaultdict(list)
    for iv in range(0x40, 0x80):
        w = wseq(iv, 40)
        d = [b ^ x for b, x in zip(bits[32:72], w)]
        s[unwind(d[:16], int("".join(map(str, d[16:40])), 2))].append(iv)
    cand.append((s, ch, bits))
allc = collections.Counter(k for s, _, _ in cand for k in s)
for init, n in allc.most_common(4):
    rows2, pdus = [], collections.Counter()
    for s, ch, bits in cand:
        if init not in s: continue
        iv = s[init][0]
        d = [b ^ x for b, x in zip(bits[32:72], wseq(iv, 40))]
        b0 = sum(d[i] << i for i in range(8)); b1 = sum(d[8 + i] << i for i in range(8))
        pdus[f"{b0:02X} {b1:02X}"] += 1
        rows2.append((int(ch.split(',')[-1]), ch, iv & 0x3F))
    print(f"CRCINIT {init:06X} fits {n}/{len(pk)}  PDU(LSB-first bytes) {dict(pdus)}")
    print("   capture-ch : IV&0x3F ->", ", ".join(f"{c}:{v}" for _, c, v in sorted(set(rows2))))
