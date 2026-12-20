"""List / extract files from a Qt binary resource (.rcc, magic 'qres').

  python rcc_extract.py <file.rcc> [outdir]

Format (qrc v1-v3): header 'qres', u32 version, u32 tree_off, u32 data_off, u32 names_off,
[u32 flags if version >= 3]. Tree nodes are 14 bytes (v1) or 22 bytes (v2+: + u64 mtime).
Node: u32 name_off, u16 flags, then dir: u32 child_count, u32 first_child | file: u16 country,
u16 lang, u32 data_off. Flags: 1 = zlib compressed, 2 = directory, 4 = zstd compressed.
Names: u16 len, u32 hash, UTF-16BE chars. Data: u32 len + bytes (zlib: u32 orig size first).
"""
import pathlib
import struct
import sys
import zlib


def main():
    src = pathlib.Path(sys.argv[1])
    out = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else None
    b = src.read_bytes()
    if b[:4] != b"qres":
        sys.exit("not a Qt rcc file")
    ver, tree, data, names = struct.unpack(">IIII", b[4:20])
    node_size = 14 if ver == 1 else 22
    print(f"rcc version {ver}, tree@{tree:#x} data@{data:#x} names@{names:#x}, size {len(b)}")

    def name(off):
        ln = struct.unpack(">H", b[names + off:names + off + 2])[0]
        return b[names + off + 6:names + off + 6 + 2 * ln].decode("utf-16-be")

    def walk(idx, path):
        base = tree + idx * node_size
        name_off, flags = struct.unpack(">IH", b[base:base + 6])
        nm = "" if idx == 0 else name(name_off)
        p = f"{path}/{nm}" if nm else path
        if flags & 2:
            count, first = struct.unpack(">II", b[base + 6:base + 14])
            for c in range(count):
                walk(first + c, p)
            return
        _, _, doff = struct.unpack(">HHI", b[base + 6:base + 14])
        ln = struct.unpack(">I", b[data + doff:data + doff + 4])[0]
        blob = b[data + doff + 4:data + doff + 4 + ln]
        kind = "raw"
        if flags & 1:
            blob = zlib.decompress(blob[4:])
            kind = "zlib"
        elif flags & 4:
            kind = "zstd(not decoded)"
        print(f"{len(blob):9d}  {kind:5s}  {p}")
        if out:
            dst = out / p.lstrip("/")
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(blob)

    walk(0, "")


if __name__ == "__main__":
    main()
