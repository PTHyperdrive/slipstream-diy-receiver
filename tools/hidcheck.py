#!/usr/bin/env python3
"""Check the open receiver's USB HID mouse path without touching the mouse (Windows only).

Asks the dongle to inject a horizontal movement into its HID report stream ("J <dx> 0"), reads the
Windows cursor position before and after, then injects the opposite movement to put the cursor back.
Tries the other direction first if the cursor sits against a screen edge. Prints HID PATH OK when the
cursor moved the way it was told to, HID PATH FAILED otherwise. Needs pyserial.
"""
import ctypes
import sys
import time

import serial
from serial.tools import list_ports

VID = 0x239A
STEP = 80   # mouse counts; Windows pointer speed and acceleration scale it, so only the sign is checked


class POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]


def cursor():
    p = POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(p))
    return p.x, p.y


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


def inject(s, dx):
    s.reset_input_buffer()
    s.write(f"\nJ {dx} 0\n".encode())
    end = time.time() + 2
    buf = b""
    while time.time() < end:
        buf += s.read(512)
        if b"OK injected" in buf:
            return True
    return False


def trial(s, dx):
    x0, y0 = cursor()
    if not inject(s, dx):
        return None
    time.sleep(0.4)
    x1, y1 = cursor()
    inject(s, -dx)   # put it back
    time.sleep(0.2)
    return x1 - x0, y1 - y0


def main():
    dev, s = open_port()
    if not s:
        print("dongle serial port (VID 239A) not found")
        print("HID PATH FAILED")
        return 1
    print(f"port {dev}")
    good = False
    try:
        for dx in (STEP, -STEP):
            r = trial(s, dx)
            if r is None:
                print(f"J {dx} 0: the dongle did not acknowledge the command")
                break
            mx, my = r
            print(f"J {dx} 0: cursor moved {mx:+d},{my:+d}")
            if mx * dx > 0 and abs(mx) >= 10 and abs(my) <= abs(mx) // 4:
                good = True
                break
    finally:
        s.close()
    print("HID PATH OK" if good else "HID PATH FAILED")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
