"""Read memory through the HarpoonRx sniffer firmware's read-only `X <addr> <len>` command.

  python memdump.py --out logs/pairing_dump [--port COMx] [--region 0xDD000:0x3000 ...]

Default regions: the receiver's storage pages (0xDD000-0xDFFFF), FICR, UICR, the bootloader version
word area (0xE0200) and the bootloader settings page (0xFF000). Each region is written to
<out>/<addr>_<len>.bin; a summary is printed.
"""
import argparse
import pathlib
import sys
import time

import serial
from serial.tools import list_ports

DEFAULT = ["0xDD000:0x3000", "0x10000000:0x400", "0x10001000:0x400", "0xE0200:0x40", "0xFF000:0x400"]


def read_region(ser, addr, length):
    ser.reset_input_buffer()
    ser.write(f"\nX {addr:X} {length}\n".encode())
    data, buf, t_end = {}, b"", time.time() + 20
    while time.time() < t_end:
        buf += ser.read(4096)
        *lines, buf = buf.split(b"\n")
        for ln in lines:
            s = ln.decode("ascii", "replace").strip()
            if s.startswith("MEM "):
                _, a, hx = s.split()
                data[int(a, 16)] = bytes.fromhex(hx)
            elif s == "MEMEND":
                out = b"".join(data[k] for k in sorted(data))
                if len(out) != length:
                    raise RuntimeError(f"got {len(out)} of {length} bytes at {addr:#x}")
                return out
            elif s.startswith("ERR"):
                raise RuntimeError(s)
    raise RuntimeError(f"timeout reading {addr:#x}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port")
    ap.add_argument("--out", default="logs/pairing_dump")
    ap.add_argument("--region", action="append")
    a = ap.parse_args()
    port = a.port or next((p.device for p in list_ports.comports() if (p.vid, p.pid) == (0x239A, 0x80DA)), None)
    if not port:
        sys.exit("HarpoonRx sniffer not found (USB 239A:80DA)")
    out = pathlib.Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    ser = serial.Serial(port, 115200, timeout=0.2)
    ser.dtr = True
    time.sleep(0.3)
    for r in a.region or DEFAULT:
        addr, length = (int(x, 0) for x in r.split(":"))
        blob = read_region(ser, addr, length)
        (out / f"{addr:08X}_{length:X}.bin").write_bytes(blob)
        used = sum(1 for b in blob if b != 0xFF)
        print(f"{addr:#010x} +{length:#x}: {used} non-0xFF bytes -> {out / f'{addr:08X}_{length:X}.bin'}")
    ser.close()
    print("DUMP COMPLETE")


if __name__ == "__main__":
    main()
