#!/usr/bin/env python3
"""Check the open receiver (receiver/) running on the dongle, over its USB serial log.

  rxcheck.py [SECONDS]   link health: every status line in the window must show the device connected
                         with the counter locked and no late TX, and at least 95% of exchanges must carry
                         a good packet. Prints LINK HEALTHY or LINK NOT HEALTHY.
  rxcheck.py --status    asks for the one-line status and checks that it has every field, including a
                         battery level. Prints STATUS OK or STATUS INCOMPLETE.
  rxcheck.py --usb       runs the firmware's W test (a 1-count report pending every pass for 2 s) and
                         needs at least 950 USB reports a second, i.e. one in nearly every 1 ms frame.
                         Prints USB RATE OK or USB RATE LOW.

Exit status 0 only when the check passes. Needs pyserial.
"""
import re
import sys
import time

import serial
from serial.tools import list_ports

VID = 0x239A   # the Adafruit nRF52 core's USB identity, used by the open receiver


def open_port(timeout=20.0):
    end = time.time() + timeout
    while time.time() < end:
        for p in list_ports.comports():
            if p.vid == VID:
                s = serial.Serial(p.device, 115200, timeout=0.2)
                s.dtr = True
                time.sleep(0.3)
                return p.device, s
        time.sleep(0.5)
    return None, None


_pending = {}   # bytes read past the line that ended an earlier read_lines() call, per port


def read_lines(s, secs, until=None):
    """Lines from the port for up to secs seconds, or until until(line) is true. Bytes that arrived in the
    same read after that line are kept for the next call, not dropped."""
    end = time.time() + secs
    buf = _pending.pop(id(s), b"")
    try:
        while True:
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                line = raw.decode("ascii", "backslashreplace").strip()
                yield line
                if until and until(line):
                    return
            if time.time() >= end:
                return
            buf += s.read(4096)
    finally:
        _pending[id(s)] = buf


def check_link(s, secs):
    s.write(b"\nS 1\n")   # stats may have been switched off by an earlier session
    st = []
    for line in read_lines(s, secs + 1.5):
        if line.startswith("ST N="):
            st.append(line)
    st = st[1:]   # the first line may cover a partial second
    if len(st) < max(1, int(secs) - 2):
        print(f"only {len(st)} status lines in {secs} s")
        return False
    ex = ok = 0
    problems = []
    for line in st:
        f = dict(re.findall(r"(\w+)=([-\w./]+)", line))
        if " connected " not in line:
            problems.append("not connected")
        if "ctr=locked" not in line:
            problems.append("counter not locked")
        if int(f.get("over", "1")) != 0:
            problems.append(f"late TX x{f.get('over')}")
        ex += int(f.get("ex", "0"))
        ok += int(f.get("ok", "0"))
    ratio = ok / ex if ex else 0.0
    print(f"{len(st)} s: {ok}/{ex} exchanges good ({ratio:.2%}); problems: {sorted(set(problems)) or 'none'}")
    return not problems and ratio >= 0.95


def check_status(s):
    s.write(b"\nstatus\n")
    line = None
    for l in read_lines(s, 5, until=lambda l: l.startswith("STATUS ")):
        if l.startswith("STATUS "):
            line = l
    if not line:
        print("no STATUS line")
        return False
    print(line)
    need = {
        "link connected": r"link=connected for=\d\d:\d\d:\d\d",
        "quality": r"good=\d+\.\d%",
        "rssi": r"rssi=-\d+dBm",
        "report rate": r"reports=\d+/s",
        "battery": r"battery=\d+%",
        "uptime": r"up=\d\d:\d\d:\d\d",
    }
    missing = [k for k, rx in need.items() if not re.search(rx, line)]
    print("missing: " + (", ".join(missing) if missing else "none"))
    return not missing


def check_usb(s, ms=2000, need=950):
    s.write(f"\nW {ms}\n".encode())
    rate = None
    for l in read_lines(s, ms / 1000 + 4, until=lambda l: l.startswith("WIGGLE ")):
        m = re.match(r"WIGGLE (\d+) reports in (\d+) ms = (\d+)/s", l)
        if m:
            n, t = int(m.group(1)), int(m.group(2))
            rate = n * 1000 / t                  # recomputed here, not taken from the firmware's figure
            print(l)
    if rate is None:
        print("no WIGGLE result")
        return False
    print(f"{rate:.0f} reports/s (need {need})")
    return rate >= need


def main():
    args = sys.argv[1:]
    dev, s = open_port()
    if not s:
        print("dongle serial port (VID 239A) not found")
        print("STATUS INCOMPLETE" if "--status" in args else "USB RATE LOW" if "--usb" in args else "LINK NOT HEALTHY")
        return 1
    print(f"port {dev}")
    try:
        if "--status" in args:
            good = check_status(s)
            print("STATUS OK" if good else "STATUS INCOMPLETE")
        elif "--usb" in args:
            good = check_usb(s)
            print("USB RATE OK" if good else "USB RATE LOW")
        else:
            secs = float(args[0]) if args else 10.0
            good = check_link(s, secs)
            print("LINK HEALTHY" if good else "LINK NOT HEALTHY")
    finally:
        s.close()
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
