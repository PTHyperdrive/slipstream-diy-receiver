"""Annotate peripheral register addresses in decompiled C with nRF52840 register names.

  python annotate_regs.py <nrf52840.h> <in.c> <out.c> [--map regmap.tsv]

Builds an address -> "PERIPH.REG" map from Nordic's MDK header (struct member comments carry
"(@ 0x...)" offsets; nested register structs and arrays are expanded) and appends /*PERIPH.REG*/
after every hex constant in 0x10000000-0x1000FFFF (FICR/UICR) and 0x40000000-0x5000FFFF.
"""
import argparse
import re

MEMBER = re.compile(r"^\s*(?:__IOM|__IM|__OM)\s+(\w+)\s+(\w+)(?:\[(\d+)\])?\s*;\s*/\*!<\s*\(@\s*0x([0-9A-Fa-f]+)\)")
NESTED = re.compile(r"^\s*(?:__IOM|__IM|__OM)?\s*(\w+_Type)\s+(\w+)(?:\[(\d+)\])?\s*;\s*/\*!<\s*\(@\s*0x([0-9A-Fa-f]+)\)")
SIZES = {"uint8_t": 1, "uint16_t": 2, "uint32_t": 4}


def parse(header):
    types, cur, body = {}, None, []
    for line in open(header, encoding="latin-1"):
        if line.strip().startswith("typedef struct"):
            cur, body = True, []
            continue
        m = re.match(r"\s*\}\s*(\w+_Type)\s*;", line)
        if cur and m:
            types[m.group(1)] = body
            cur = None
            continue
        if cur:
            mm = MEMBER.match(line)
            if mm:
                body.append(("reg", mm.group(2), int(mm.group(3) or 1), int(mm.group(4), 16), SIZES.get(mm.group(1), 4)))
                continue
            mn = NESTED.match(line)
            if mn:
                body.append(("sub", mn.group(2), int(mn.group(3) or 1), int(mn.group(4), 16), mn.group(1)))
    bases = {}
    for line in open(header, encoding="latin-1"):
        m = re.match(r"#define\s+NRF_(\w+?)_BASE\s+0x([0-9A-Fa-f]+)UL", line)
        if m:
            bases[m.group(1)] = int(m.group(2), 16)
    inst = {}
    for line in open(header, encoding="latin-1"):
        m = re.match(r"#define\s+NRF_(\w+)\s+\(\((NRF_\w+_Type)\s*\*\)\s*NRF_(\w+)_BASE\)", line)
        if m and m.group(3) in bases:
            inst[m.group(1)] = (bases[m.group(3)], m.group(2))
    return types, inst


def type_size(types, t):
    end = 0
    for kind, name, n, off, x in types.get(t, []):
        sz = x if kind == "reg" else type_size(types, x)
        end = max(end, off + n * sz)
    return end


def expand(types, t, base, prefix, out, depth=0):
    for kind, name, n, off, x in types.get(t, []):
        if kind == "reg":
            for i in range(n):
                out.setdefault(base + off + i * x, f"{prefix}{name}" + (f"[{i}]" if n > 1 else ""))
        elif depth < 3:
            stride = type_size(types, x) or 4
            for i in range(n):
                expand(types, x, base + off + i * stride, f"{prefix}{name}" + (f"[{i}]" if n > 1 else "") + ".", out, depth + 1)


ELEM = {"undefined1": 1, "byte": 1, "char": 1, "uchar": 1, "bool": 1, "undefined2": 2, "ushort": 2, "short": 2}


def annotate_dat(text, img, base, regmap, inst):
    """Ghidra renders `ldr rX,=0x40001000; str rY,[rX,#0x504]` as `DAT_lit[0x141]` or, after an
    alias `p = DAT_lit;`, as `p[0x141]` / `*(T *)(p + 0x504)`. Resolve the literal's value and name
    the register (index scaled by the pointer's element size)."""
    names = {b: n for n, (b, t) in sorted(inst.items(), key=lambda kv: -len(kv[0]))}

    def lit(sym):
        off = int(sym[4:], 16) - base
        return int.from_bytes(img[off:off + 4], "little") if 0 <= off <= len(img) - 4 else None

    def periph(v):
        return v is not None and (0x40000000 <= v < 0x50001000 or 0x10000000 <= v < 0x10002000)

    out_funcs = []
    for block in re.split(r"(?=^// ===== )", text, flags=re.M):
        elem = {}
        for m in re.finditer(r"^\s*(\w+)\s*\*\s*(\w+);", block, flags=re.M):
            elem[m.group(2)] = ELEM.get(m.group(1), 4)
        # flow-sensitive (line order) aliasing: locals are reused for different peripherals
        alias = {}
        lines = []
        for line in block.split("\n"):
            current = dict(alias)
            for m in re.finditer(r"\bDAT_[0-9a-f]{8}\b", line):
                v = lit(m.group(0))
                if periph(v):
                    current[m.group(0)] = v

            def idx(m, cur=current):
                var, n = m.group(1), int(m.group(2), 0)
                addr = cur[var] + n * elem.get(var, 4)
                nm = regmap.get(addr)
                return m.group(0) + (f"/*{nm}*/" if nm else f"/*{addr:#x}*/")

            def plus(m, cur=current):
                var, n = m.group(1), int(m.group(2), 0)
                addr = cur[var] + n
                nm = regmap.get(addr)
                return m.group(0) + (f"/*{nm}*/" if nm else f"/*{addr:#x}*/")

            # an assignment on this line changes the alias for the following lines only
            asg = re.match(r"\s*(\w+)\s*=\s*(.+);\s*$", line)
            if current:
                keys = "|".join(map(re.escape, sorted(current, key=len, reverse=True)))
                line = re.sub(rf"\b({keys})\[(0x[0-9a-f]+|\d+)\]", idx, line)
                line = re.sub(rf"\(\s*({keys})\s*\+\s*(0x[0-9a-f]+|\d+)\s*\)", plus, line)
                line = re.sub(r"\b(DAT_[0-9a-f]{8})\b(?![\[/])",
                              lambda m: m.group(0) + (f"/*={names.get(current[m.group(1)], hex(current[m.group(1)]))}*/"
                                                      if m.group(1) in current else ""), line)
            # every other literal: show the word it holds
            line = re.sub(r"\b(DAT_[0-9a-f]{8})\b(?![\[/])",
                          lambda m: m.group(0) + (f"/*={lit(m.group(1)):#x}*/" if lit(m.group(1)) is not None else ""), line)
            if asg and not asg.group(1).startswith("DAT_"):
                rhs = re.fullmatch(r"(DAT_[0-9a-f]{8})", asg.group(2).strip())
                v = lit(rhs.group(1)) if rhs else None
                if periph(v):
                    alias[asg.group(1)] = v
                else:
                    alias.pop(asg.group(1), None)
            lines.append(line)
        out_funcs.append("\n".join(lines))
    return "".join(out_funcs)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("header")
    ap.add_argument("src")
    ap.add_argument("dst")
    ap.add_argument("--map")
    ap.add_argument("--bin", help="image the C came from: resolve DAT_xxxxxxxx literals that hold peripheral bases")
    ap.add_argument("--base", default="0x26000")
    a = ap.parse_args()
    types, inst = parse(a.header)
    regmap = {}
    # prefer short canonical names: process non-secure/plain instances in a stable order
    for name, (base, t) in sorted(inst.items(), key=lambda kv: (len(kv[0]), kv[0])):
        expand(types, t, base, f"{name}.", regmap)
    if a.map:
        with open(a.map, "w") as f:
            for addr in sorted(regmap):
                f.write(f"{addr:#010x}\t{regmap[addr]}\n")
    src = open(a.src, encoding="utf-8", errors="replace").read()

    def rep(m):
        v = int(m.group(0), 16)
        nm = regmap.get(v)
        return f"{m.group(0)}/*{nm}*/" if nm else m.group(0)

    out = re.sub(r"0x(?:1000[0-9a-fA-F]{4}|[45]00[0-9a-fA-F]{5})\b", rep, src)
    if a.bin:
        out = annotate_dat(out, open(a.bin, "rb").read(), int(a.base, 0), regmap, inst)
    open(a.dst, "w", encoding="utf-8").write(out)
    hits = len(re.findall(r"/\*[A-Z0-9_]+\.[^*]+\*/", out))
    print(f"{len(regmap)} registers mapped, {hits} annotations written to {a.dst}")


if __name__ == "__main__":
    main()
