#!/usr/bin/env python3
"""Check that real mouse input reaches the open receiver: decoded reports from the dongle's report trace (M 1).

  r5check.py [SECONDS] [--buttons]
                         watches for up to SECONDS (default 300) while the user moves the mouse, presses each of
                         the five buttons and rolls the wheel both ways (one action at a time: the trace keeps 16
                         reports a second). Stops early once everything has been seen. Prints R5 INPUTS OK or
                         R5 INPUTS MISSING with what was not seen.
  --buttons              also waits for the dongle's own button: a short press (LEDs off and on again), a 3 s
                         hold (link restart) and an 8 s hold (pairing, then "PAIR verified" on a pairing
                         build). Prints R7 BUTTON OK or R7 BUTTON MISSING as well.
Report layout (docs/PROTOCOL.md): payload byte 0 bit 0 = report present, byte 1 = type, then buttons u16,
dX s16, dY s16, wheel s8.
"""
import sys, time
import rxcheck

NAMES = {0x01: "left", 0x02: "right", 0x04: "middle", 0x08: "back", 0x10: "forward"}


def s16(lo, hi):
    v = lo | hi << 8
    return v - 0x10000 if v & 0x8000 else v


BUTTON_EVENTS = {"LEDs off": "BUTTON LEDs off", "LEDs on": "BUTTON LEDs on", "3 s hold": "BUTTON long press",
                 "8 s hold": "BUTTON 8 s: pairing", "pairing verified": "PAIR verified"}


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    want_buttons = "--buttons" in sys.argv
    secs = float(args[0]) if args else 300.0
    dev, s = rxcheck.open_port()
    if not s:
        print("dongle not found\nR5 INPUTS MISSING"); return 1
    s.write(b"\nS 0\n"); time.sleep(0.2); s.write(b"\nM 1\n")
    buttons, wheel_up, wheel_down, moved, reports = 0, False, False, False, 0
    seen_btn = set()
    end = time.time() + secs
    def missing():
        m = [n for b, n in NAMES.items() if not buttons & b]
        if not wheel_up: m.append("wheel up")
        if not wheel_down: m.append("wheel down")
        if not moved: m.append("movement")
        if want_buttons:
            m += [k for k in BUTTON_EVENTS if k not in seen_btn]
        return m
    last = None
    while time.time() < end and missing():
        try:
            lines = list(rxcheck.read_lines(s, 1.0))
        except Exception as e:   # the port can vanish for a moment; reopen it
            print(f"serial port lost ({e.__class__.__name__}), reopening", flush=True)
            try: s.close()
            except Exception: pass
            dev, s = rxcheck.open_port(30)
            if not s:
                break
            s.write(b"\nS 0\n"); time.sleep(0.2); s.write(b"\nM 1\n")
            continue
        for line in lines:
            for k, prefix in BUTTON_EVENTS.items():
                if line.startswith(prefix):
                    seen_btn.add(k); print(line, flush=True)
            if not line.startswith("REP "):
                continue
            hx = line.rsplit(" ", 1)[-1]
            try:
                pl = bytes.fromhex(hx)
            except ValueError:
                continue
            if len(pl) < 9 or not pl[0] & 1:
                continue
            reports += 1
            buttons |= pl[2] | pl[3] << 8
            dx, dy, w = s16(pl[4], pl[5]), s16(pl[6], pl[7]), (pl[8] - 256 if pl[8] & 0x80 else pl[8])
            moved |= dx != 0 or dy != 0
            wheel_up |= w > 0
            wheel_down |= w < 0
        m = missing()
        if m != last:
            print(f"{reports} reports so far; still to see: {', '.join(m) or 'nothing'}", flush=True); last = m
    if s:
        try: s.write(b"\nM 0\n"); s.close()
        except Exception: pass
    m = missing()
    inputs_missing = [x for x in m if x not in BUTTON_EVENTS]
    btn_missing = [x for x in m if x in BUTTON_EVENTS]
    print(f"buttons seen: {', '.join(n for b, n in NAMES.items() if buttons & b) or 'none'}; wheel up {wheel_up}, "
          f"down {wheel_down}; movement {moved}; {reports} reports decoded")
    print("R5 INPUTS OK" if not inputs_missing else "R5 INPUTS MISSING: " + ", ".join(inputs_missing))
    if want_buttons:
        print(f"button events seen: {', '.join(k for k in BUTTON_EVENTS if k in seen_btn) or 'none'}")
        print("R7 BUTTON OK" if not btn_missing else "R7 BUTTON MISSING: " + ", ".join(btn_missing))
    return 0 if not m else 1


if __name__ == "__main__":
    sys.exit(main())
