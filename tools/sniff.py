"""HarpoonRx sniffer logger.

Opens the sniffer's USB serial port, optionally sends commands, logs every line with a timestamp to
logs/, prints ESB/SB/SWP/CFG lines live, and prints a summary at the end.

  python sniff.py [--port COMx] --seconds 60 [--cmd "c 40" --cmd "t 60"] [--raw]
"""
import argparse
import collections
import datetime
import pathlib
import re
import sys
import time

import serial

ROOT = pathlib.Path(__file__).resolve().parent.parent


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", help="serial port (default: auto-detect the sniffer, USB 239A:80DA)")
    ap.add_argument("--seconds", type=float, default=30, help="0 = run until Ctrl+C")
    ap.add_argument("--cmd", action="append", default=[], help="command line to send first (repeatable)")
    ap.add_argument("--raw", action="store_true", help="also echo RAW lines live")
    ap.add_argument("--tag", default="", help="suffix for the log file name")
    a = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    logdir = ROOT / "logs"
    logdir.mkdir(exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    logpath = logdir / f"sniff_{stamp}{('_' + a.tag) if a.tag else ''}.log"

    if not a.port:
        from serial.tools import list_ports
        a.port = next((p.device for p in list_ports.comports() if (p.vid, p.pid) == (0x239A, 0x80DA)), None)
        if not a.port:
            sys.exit("sniffer not found (USB 239A:80DA); pass --port")
    ser = serial.Serial(a.port, 115200, timeout=0.2)
    ser.dtr = True
    time.sleep(0.3)
    ser.reset_input_buffer()
    ser.write(b"\n")            # flush junk the port open leaves in the firmware's command buffer
    time.sleep(0.15)
    for c in a.cmd:
        ser.write((c + "\n").encode())
        time.sleep(0.15)
    ser.write(b"?\n")

    counts = collections.Counter()
    strong = collections.Counter()
    esb = collections.Counter()
    sb = collections.Counter()
    raw_heads = collections.Counter()
    raw_ch = collections.Counter()
    syncs = []
    t0 = time.time()
    buf = b""
    with open(logpath, "w", encoding="utf-8", newline="\n") as log:
        try:
            while a.seconds == 0 or time.time() - t0 < a.seconds:
                chunk = ser.read(4096)
                if not chunk:
                    continue
                buf += chunk
                *lines, buf = buf.split(b"\n")
                for ln in lines:
                    s = ln.decode("ascii", "replace").strip()
                    if not s:
                        continue
                    t = time.time() - t0
                    log.write(f"{t:9.3f} {s}\n")
                    kind = s.split(" ", 1)[0]
                    counts[kind] += 1
                    if kind == "SWP":
                        m = re.search(r"syncs=(\d+)", s)
                        if m:
                            syncs.append(int(m.group(1)))
                        m = re.search(r"strong=(\S+)", s)
                        if m and m.group(1) != "-":
                            for part in m.group(1).split(","):
                                ch, n = part.split(":")
                                strong[int(ch)] += int(n)
                    elif kind == "ESB":
                        m = re.search(r"a=(\w+)", s)
                        esb[m.group(1) if m else "?"] += 1
                    elif kind == "SB":
                        m = re.search(r"head=(\w+)", s)
                        sb[m.group(1)[:6] if m else "?"] += 1
                    elif kind == "RAW":
                        f = s.split()
                        raw_ch[f[1]] += 1
                        raw_heads[f[-1][:8]] += 1
                    if kind in ("ESB", "SB", "CFG", "ERR") or (kind == "SWP" and len(syncs) % 5 == 1) or (a.raw and kind == "RAW"):
                        print(f"{t:8.2f} {s}", flush=True)
        except KeyboardInterrupt:
            pass
    ser.close()

    print("\n=== summary ===")
    print("log:", logpath)
    print("lines:", dict(counts))
    if syncs:
        print(f"syncs per sweep/stat period: min={min(syncs)} avg={sum(syncs)/len(syncs):.0f} max={max(syncs)} (n={len(syncs)})")
    if strong:
        print("strong captures by channel:", ", ".join(f"{c}:{n}" for c, n in sorted(strong.items())))
    if esb:
        print("ESB addresses:", esb.most_common(10))
    if sb:
        print("SB heads:", sb.most_common(10))
    if raw_ch:
        print("RAW by channel:", raw_ch.most_common(15))
        print("RAW first 4 bytes:", raw_heads.most_common(15))


if __name__ == "__main__":
    sys.exit(main())
