"""Dewhiten + decode BLE advertising PDUs (AA 8E89BED6) from sniffer logs (1 Mbps captures)."""
import collections, re, sys
def bits_of(h): return [int(b) for i in range(0, len(h), 2) for b in f"{int(h[i:i+2],16):08b}"]
def wseq(iv, n):
    st, out = iv, []
    for _ in range(n):
        o = st & 1; out.append(o)
        if o: st ^= 0x88
        st >>= 1
    return out
CI = {2: 37, 26: 38, 80: 39}
SYNC = bits_of("6B7D9171")
seen = collections.Counter()
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    f = line.split()
    if len(f) < 4 or f[1] != "RAW": continue
    kv = dict(x.split("=", 1) for x in f[2:] if "=" in x)
    ch = int(kv["ch"]); ci = CI.get(ch)
    if ci is None: continue
    s = bits_of(kv["p"]) + bits_of(f[-1])
    for i in range(len(s) - 32):
        if s[i:i+32] == SYNC: break
    else: continue
    body = s[i+32:]
    w = wseq(0x40 | ci, len(body))
    d = [a ^ b for a, b in zip(body, w)]
    by = bytes(sum(d[k*8 + j] << j for j in range(8)) for k in range(len(d)//8))
    seen[by.hex()] += 1
for h, n in seen.most_common(3):
    b = bytes.fromhex(h)
    t, ln = b[0] & 0x0F, b[1]
    print(f"x{n}  hdr={b[0]:02X} type={t} TxAdd={(b[0]>>6)&1} len={ln}  raw={h}")
    if len(b) >= 8:
        print("   AdvA =", ":".join(f"{x:02X}" for x in reversed(b[2:8])))
        ad = b[8:2+ln]
        k = 0
        while k < len(ad) and ad[k]:
            L = ad[k]; typ = ad[k+1] if k+1 < len(ad) else None; val = ad[k+2:k+1+L]
            print(f"   AD type 0x{typ:02X}: {val.hex()}  {val.decode('ascii','replace') if typ in (8,9) else ''}")
            k += L + 1
