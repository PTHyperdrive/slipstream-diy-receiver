"""Minimal Nordic Secure DFU (serial / USB CDC) uploader for the Nordic Open bootloader of the nRF52840 Dongle
(PCA10059), also when it is flashed on another nRF52840 board such as a Pro Micro nRF52840.

Builds an unsigned init packet (dfu-cc protobuf) for an application image and sends it with the
SDK 15+ serial DFU protocol (SLIP framing). No signature is needed by the "Open DFU Bootloader".

  python nrfdfu.py --hex ../build/sniffer.ino.hex            # board already in DFU mode (1915:521F)
  python nrfdfu.py --hex ../build/sniffer.ino.hex --wait 120  # press the dongle's RESET button

The Adafruit core image links at 0x26000 and needs S140 6.1.1 (FWID 0xB6) already on the dongle.
"""
import argparse
import hashlib
import struct
import sys
import time
import zlib

import serial
from serial.tools import list_ports

NORDIC_VID, DFU_PID = 0x1915, 0x521F
APP_VIDS = {0x239A, 0x1915}

RESULTS = {0x00: "invalid opcode", 0x02: "opcode not supported", 0x03: "invalid parameter",
           0x04: "insufficient resources", 0x05: "invalid object", 0x07: "unsupported type",
           0x08: "operation not permitted", 0x0A: "operation failed", 0x0B: "extended error"}
EXT = {0x02: "wrong command format", 0x03: "unknown command", 0x04: "init command invalid",
       0x05: "fw version failure", 0x06: "hw version failure", 0x07: "sd version failure",
       0x08: "signature missing", 0x09: "wrong hash type", 0x0A: "hash failed",
       0x0B: "wrong signature type", 0x0C: "verification failed", 0x0D: "insufficient space"}


class DfuError(Exception):
    pass


# ---------------- Intel HEX
def read_hex(path):
    mem, base = {}, 0
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line.startswith(":"):
                continue
            b = bytes.fromhex(line[1:])
            if sum(b) & 0xFF:
                raise ValueError("bad hex checksum: " + line)
            n, addr, typ, data = b[0], (b[1] << 8) | b[2], b[3], b[4:4 + b[0]]
            if typ == 0:
                for i, x in enumerate(data):
                    mem[base + addr + i] = x
            elif typ == 1:
                break
            elif typ == 2:
                base = ((data[0] << 8) | data[1]) << 4
            elif typ == 4:
                base = ((data[0] << 8) | data[1]) << 16
    lo, hi = min(mem), max(mem) + 1
    out = bytearray(b"\xff" * (hi - lo))
    for a, x in mem.items():
        out[a - lo] = x
    return lo, bytes(out)


# ---------------- protobuf (just enough for dfu-cc.proto)
def varint(v):
    out = bytearray()
    while True:
        b, v = v & 0x7F, v >> 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return bytes(out)


def f_varint(field, v):
    return varint(field << 3) + varint(v)


def f_bytes(field, b):
    return varint((field << 3) | 2) + varint(len(b)) + b


def init_packet(app, fw_version, hw_version, sd_req, reverse_hash=True):
    digest = hashlib.sha256(app).digest()
    if reverse_hash:
        digest = digest[::-1]                       # nrfutil stores the SHA-256 little-endian
    hash_msg = f_varint(1, 3) + f_bytes(2, digest)  # hash_type = SHA256
    init = (f_varint(1, fw_version) + f_varint(2, hw_version)
            + f_bytes(3, b"".join(varint(x) for x in sd_req))   # sd_req, packed
            + f_varint(4, 0)                                    # type = APPLICATION
            + f_varint(5, 0) + f_varint(6, 0) + f_varint(7, len(app))
            + f_bytes(8, hash_msg) + f_varint(9, 0))            # is_debug = false
    command = f_varint(1, 1) + f_bytes(2, init)                 # op_code = INIT
    return f_bytes(1, command)                                   # Packet.command


# ---------------- SLIP + transport
def slip(data):
    out = bytearray()
    for b in data:
        if b == 0xC0:
            out += b"\xDB\xDC"
        elif b == 0xDB:
            out += b"\xDB\xDD"
        else:
            out.append(b)
    out.append(0xC0)
    return bytes(out)


def unslip(data):
    return bytes(data).replace(b"\xDB\xDC", b"\xC0").replace(b"\xDB\xDD", b"\xDB")


class Dfu:
    def __init__(self, port, open_timeout=10.0):
        # Windows may list the COM port a moment before its device file exists, so retry quickly
        # until the port opens.
        t_end = time.time() + open_timeout
        while True:
            try:
                self.s = serial.Serial(port, 115200, timeout=0.5)
                break
            except serial.SerialException:
                if time.time() > t_end:
                    raise
                time.sleep(0.1)
        self.mtu = 0

    def close(self):
        self.s.close()

    def req(self, payload, timeout=5.0):
        self.s.write(slip(payload))
        op, buf, deadline = payload[0], bytearray(), time.time() + timeout
        while time.time() < deadline:
            b = self.s.read(1)
            if not b:
                continue
            if b[0] != 0xC0:
                buf += b
                continue
            if not buf:
                continue
            data, buf = unslip(buf), bytearray()
            if len(data) >= 3 and data[0] == 0x60 and data[1] == op:
                if data[2] != 0x01:
                    msg = RESULTS.get(data[2], hex(data[2]))
                    if data[2] == 0x0B and len(data) > 3:
                        msg += ": " + EXT.get(data[3], hex(data[3]))
                    raise DfuError(f"opcode 0x{op:02X} failed: {msg}")
                return data[3:]
        raise DfuError(f"timeout waiting for response to opcode 0x{op:02X}")

    def write(self, data):
        chunk = (self.mtu - 1) // 2 - 1
        for i in range(0, len(data), chunk):
            self.s.write(slip(b"\x08" + data[i:i + chunk]))

    def crc(self):
        off, crc = struct.unpack("<II", self.req(b"\x03")[:8])
        return off, crc

    def send_object(self, obj_type, data, total_before, running):
        self.req(b"\x01" + bytes([obj_type]) + struct.pack("<I", len(data)))
        self.write(data)
        off, crc = self.crc()
        want = zlib.crc32(running) & 0xFFFFFFFF
        if off != total_before + len(data) or crc != want:
            raise DfuError(f"CRC mismatch: device off={off} crc={crc:08X}, expected off={total_before + len(data)} crc={want:08X}")
        self.req(b"\x04", timeout=15.0)


def find_port(vid, pid=None):
    for p in list_ports.comports():
        if p.vid == vid and (pid is None or p.pid == pid):
            return p.device
    return None


def main():
    ap = argparse.ArgumentParser()
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--hex", help="Intel HEX application image")
    src.add_argument("--bin", help="raw application image (load address from --base)")
    ap.add_argument("--base", type=lambda x: int(x, 0), default=0x26000, help="load address for --bin")
    ap.add_argument("--port", help="DFU port (default: auto-detect 1915:521F)")
    ap.add_argument("--touch", action="store_true", help="1200-baud touch the running app first")
    ap.add_argument("--app-port", help="app port for --touch (default: auto-detect)")
    ap.add_argument("--wait", type=float, default=0, help="seconds to wait for the DFU port to appear")
    ap.add_argument("--fw-version", type=lambda x: int(x, 0), default=1000)
    ap.add_argument("--hw-version", type=lambda x: int(x, 0), default=52)
    ap.add_argument("--sd-req", default="0xB6", help="comma list of SoftDevice FWIDs (S140 6.1.1 = 0xB6)")
    ap.add_argument("--no-reverse-hash", action="store_true")
    a = ap.parse_args()

    if a.hex:
        start, app = read_hex(a.hex)
    else:
        start, app = a.base, open(a.bin, "rb").read()
    print(f"image: {a.hex or a.bin}  start=0x{start:05X}  size={len(app)}  sha256={hashlib.sha256(app).hexdigest()[:16]}...")
    if start != 0x26000:
        print("WARNING: image does not start at 0x26000 (S140 6.1.1 app start)")

    port = a.port or find_port(NORDIC_VID, DFU_PID)
    if a.touch and not port:
        app_port = a.app_port or next((p.device for p in list_ports.comports() if p.vid in APP_VIDS and p.pid != DFU_PID), None)
        if not app_port:
            sys.exit("no running app port found for --touch")
        # Bootloaders that honour a 1200-baud touch (Adafruit's) reboot into DFU here. The Nordic Open
        # bootloader (the PCA10059's) does not: it enters DFU only after a pin reset or with no valid
        # app (its GPREGRET entry is compiled out, see docs/PROTOCOL.md), so --wait and the RESET button
        # take over below.
        print(f"1200-baud touch on {app_port}")
        try:
            serial.Serial(app_port, 1200).close()
        except serial.SerialException as e:
            print(f"  touch failed ({e.__class__.__name__})")
        t_end = time.time() + 4
        while time.time() < t_end and not port:
            time.sleep(0.1)
            port = find_port(NORDIC_VID, DFU_PID)
        if not port:
            print("  no DFU port after the touch: this bootloader needs the dongle's RESET button")
    if a.wait and not port:
        print(f"waiting up to {a.wait:.0f}s for the DFU bootloader (press the dongle's RESET button)...", flush=True)
        t_end = time.time() + a.wait
        while time.time() < t_end and not port:
            time.sleep(0.2)
            port = find_port(NORDIC_VID, DFU_PID)
        if port:
            time.sleep(0.1)
    if not port:
        sys.exit("DFU bootloader port (1915:521F) not found")
    print("DFU port:", port)

    sd_req = [int(x, 0) for x in a.sd_req.split(",")]
    init = init_packet(app, a.fw_version, a.hw_version, sd_req, reverse_hash=not a.no_reverse_hash)

    d = Dfu(port)
    try:
        d.req(b"\x02\x00\x00")                                   # packet receipt notification off
        d.mtu = struct.unpack("<H", d.req(b"\x07")[:2])[0]
        print("MTU:", d.mtu)

        max_cmd = struct.unpack("<III", d.req(b"\x06\x01")[:12])[0]
        if len(init) > max_cmd:
            raise DfuError(f"init packet {len(init)} > max {max_cmd}")
        d.send_object(1, init, 0, init)
        print(f"init packet accepted ({len(init)} bytes)")

        max_data = struct.unpack("<III", d.req(b"\x06\x02")[:12])[0]
        sent, t0 = 0, time.time()
        while sent < len(app):
            obj = app[sent:sent + max_data]
            d.send_object(2, obj, sent, app[:sent + len(obj)])
            sent += len(obj)
            print(f"\r  {sent}/{len(app)} bytes", end="", flush=True)
        print(f"\ndone in {time.time() - t0:.1f}s, device is validating and rebooting")
    finally:
        d.close()


if __name__ == "__main__":
    try:
        main()
    except DfuError as e:
        sys.exit(f"DFU error: {e}")
