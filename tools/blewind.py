# observed whitening states at PDU start (gauge low bits g), per capture channel(s)
obs = {"14,15":0,"12,13":1,"18,19":2,"16,17":3,"6,7":4,"4":5,"11":6,"8,9":7,"32,33":8,"31":9,"34,35":11,
       "23":12,"20,21":13,"28,29":14,"25":15,"48,49":16,"47":17,"52,53":18,"50,51":19,"40,41":20,"38":21,"44,45":22,"43":23}
def step(s):            # one whitening step, nRF DATAWHITEIV convention
    o = s & 1
    if o: s ^= 0x88
    return s >> 1
def back(s):            # inverse step
    for p in range(128):
        if step(p) == s: return p
for g in range(4):
    for N in range(127):
        ivs = {}
        for ch, k in obs.items():
            s = (k << 2) | g
            for _ in range(N): s = back(s)
            ivs[ch] = s
        if all(v & 0x40 for v in ivs.values()):
            print(f"gauge {g} N={N}: all IVs have bit6 -> ", ", ".join(f"{c}:{v & 0x3F}" for c, v in sorted(ivs.items(), key=lambda x: int(x[0].split(',')[0]))))
