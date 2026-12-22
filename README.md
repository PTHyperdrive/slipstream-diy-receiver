# slipstream-diy-receiver: rebuild a lost Corsair SLIPSTREAM receiver on an nRF52840 board

Lost the 2.4 GHz USB receiver of your **Corsair HARPOON RGB WIRELESS** mouse? The original SLIPSTREAM
WIRELESS USB Receiver is a Nordic **nRF52840** running a Nordic-SDK application, and Corsair publishes
that application, unencrypted, on its own firmware server. This project lets you put it on a cheap
nRF52840 board with Nordic's Open DFU bootloader and pair your mouse to it with iCUE, exactly like a
genuine receiver. It also has an **open receiver firmware** of its own (MIT, written from scratch, see
below) for when you want to see what the link is doing.

> **No Corsair code is in this repository.** `tools/fetch_firmware.py` downloads the receiver firmware
> from Corsair's public server on *your* machine and verifies it against pinned SHA-512 hashes.
> Use it only to restore your own device. This project is not affiliated with or endorsed by Corsair;
> CORSAIR, iCUE, SLIPSTREAM and HARPOON are Corsair trademarks. Flashing is at your own risk.

## What you get

- The board enumerates as **`1B1C:1BA6` "CORSAIR SLIPSTREAM WIRELESS USB Receiver"**.
- iCUE recognises it as a **SLIPSTREAM WIRELESS DONGLE** and pairs the mouse to it.
- The mouse then runs wirelessly through it (`HARPOON RGB WIRELESS ... -> Wireless` in the iCUE log).

Tested end to end with a HARPOON RGB WIRELESS (RGP0075) on a **Pro Micro nRF52840** (nice!nano-style)
board flashed with the Nordic Open bootloader of the **nRF52840 Dongle (PCA10059)**. A real PCA10059 has the
same chip, crystal and bootloader and should behave the same, but we have not tried one. Other mice and
keyboards from the same SLIPSTREAM generation (iCUE "MultipointMode_2" devices) may work too: reports
welcome.

## Requirements

| Item | Why |
|---|---|
| nRF52840 board with the **Nordic Open USB DFU bootloader** (USB `1915:521F` in DFU mode): the PCA10059's own, or a Pro Micro nRF52840 flashed with it | `tools/nrfdfu.py` speaks that bootloader's DFU protocol. Pro Micro boards usually ship with Adafruit's UF2 bootloader instead; that one is not supported here (untested) |
| **SoftDevice S140 v6.1.x** already on the board (app area starts at `0x26000`) | Corsair's application is linked at `0x26000` and calls the SoftDevice |
| **32.768 kHz crystal** on the board | the firmware starts the low-frequency clock from the crystal (the PCA10059 and our Pro Micro have one) |
| Bootloader at `0xE0000` or higher | the firmware stores pairing data at `0xDD000`-`0xDFFFF` |
| Python 3.9+ with `pyserial` (`pip install pyserial`), optional Node.js 18+ for the checks | tools |
| Windows + Corsair iCUE 5 | pairing |

A board without S140 v6.1.x needs it installed first (for example with Nordic's `nrfutil`: SoftDevice
`s140_nrf52_6.1.1_softdevice.hex`, FWID `0xB6`); this step is not automated or tested here yet.

## Build your receiver

Run everything from the repository root.

```bash
pip install pyserial

# 1. Download Corsair's receiver firmware from Corsair and verify it (writes corsair/fw/, ignored by git)
python tools/fetch_firmware.py

# 2. Optional static checks: hashes, flash layout, no pointers into the bootloader
node gates/g1-image.mjs
node gates/g2-layout.mjs

# 3. Start the uploader, then put the board in DFU mode with a pin reset: press its RESET button
#    (or short RST to GND on a board without one). The tool waits for the DFU port.
python tools/nrfdfu.py --bin corsair/fw/dongle_5.6.126/Cerebro_Dongle_App_v5.6.126.bin --base 0x26000 --wait 120
```

After a few seconds the board re-enumerates as **CORSAIR SLIPSTREAM WIRELESS USB Receiver**.

If the bootloader rejects the upload:

- `sd version failure`: your board has a different SoftDevice. The image needs S140 v6.1.x; the
  default `--sd-req 0xB6` is S140 6.1.1 (pass the FWID of your 6.1.x build, e.g. `--sd-req 0xAE`).
- `fw version failure`: the bootloader refuses a lower application version than it has stored;
  pass a higher one, e.g. `--fw-version 2000`.

## Pair the mouse

1. Plug the receiver in and connect the mouse with its **USB cable**. Start iCUE.
2. iCUE only pairs SLIPSTREAM devices whose firmware major version is **2 or higher**. If the mouse
   is older (ours was 0.6.70), use **Device Settings → Firmware → Update Now** (we got 5.0.129).
   With the receiver plugged in, iCUE paired the mouse to it automatically right after the update
   (`cue.pairing.direct: Pairing finished ... hasKey: true`). If that does not happen, try **Device
   Settings → USB Wireless Receiver Pairing → Pair** (we did not need it, so this path is untested).
3. Unplug the cable and switch the mouse to **2.4GHz**. Done.

Mouse firmware 1.0.0 and later uses an encrypted SLIPSTREAM link; that is fine, the receiver firmware
handles it.

## Notes and recovery

- iCUE shows the receiver's bootloader version as nonsense (e.g. `208.12.63711`): the firmware reads
  Corsair's bootloader version word at `0xE0200`, which is Nordic bootloader code on this board.
  Harmless.
- **Do not let iCUE update the receiver firmware.** Corsair's updater expects Corsair's bootloader;
  on this board it would leave the receiver in Nordic DFU mode. Just flash the application again.
- To go back to anything else, press RESET to enter Nordic DFU and flash another application. The
  bootloader runs before any application, so this does not depend on what is flashed. It enters DFU only
  after a pin reset (or when no valid application is present): an application cannot reboot it into DFU,
  so a 1200-baud touch does nothing. Once entered, DFU stays open for minutes.
- DFU leaves the pairing pages (`0xDD000`-`0xDFFFF`) alone, so the pairing survives reflashing and is shared
  by Corsair's firmware and the open firmware below.

## Open receiver firmware (optional)

`receiver/` is our own firmware for the same board, written from the protocol notes in
[`docs/PROTOCOL.md`](docs/PROTOCOL.md). It contains no Corsair code. It runs a mouse that is **already
paired** (pair it with Corsair's firmware and iCUE first, as above): at boot it reads the pairing record
that firmware left in flash, so no key or ID is compiled in.

What it does, measured with our HARPOON RGB WIRELESS:

- runs the 2.4 GHz link: the mouse joins within a second and sends 2000 reports a second over the air;
  10 minutes without losing the link, 99.4-100 % good exchanges;
- presents the mouse to the PC as a plain USB HID mouse. USB Full-Speed allows one report per 1 ms frame,
  so the PC gets 1000 reports a second; each carries the movement of the radio reports since the last one;
- prints a live debug log and a one-line `status` over USB serial: link state, good exchanges, RSSI,
  retransmissions, report rate, joins and losses, battery level and charging state (read from the mouse),
  USB report rate;
- shows the link state on the LED and takes an optional button (`receiver/board.h`);
- `unpair` erases the pairing (rewrites the record like a fresh receiver; not yet tried on hardware). After
  that the mouse has to be paired again with Corsair's firmware and iCUE.

What it does not do: pairing (a separate module, not published yet; see `docs/PROTOCOL.md`), multipoint,
channel changes, or anything iCUE does over its own interfaces (lighting, DPI). The board enumerates as the
Adafruit core's `239A:80DA` with a HID mouse and a serial port, not as a Corsair receiver.

Build and flash it (Adafruit nRF52 core 1.7.0, `arduino-cli`):

```bash
arduino-cli core install adafruit:nrf52@1.7.0 --additional-urls https://adafruit.github.io/arduino-board-index/package_adafruit_index.json
arduino-cli compile --fqbn adafruit:nrf52:pca10056 --output-dir build/receiver receiver
python tools/nrfdfu.py --hex build/receiver/receiver.ino.hex --wait 120     # then press RESET
```

Pick the board at the top of `receiver/board.h` (`HRX_BOARD`):

| `HRX_BOARD` | Board | LED | Button |
|---|---|---|---|
| `2` (default) | Pro Micro nRF52840 (nice!nano-style) | blue LED on P0.15: on = connected (flickers with mouse activity), dips off each second = more than 10 % loss, slow blink = searching, double blink = not paired | none on the board: wire one from D9 (P1.06) to GND |
| `1` | nRF52840 Dongle PCA10059 (builds; not tried on hardware) | LED2 red = searching, green = connected, yellow = more than 10 % loss, blinking red = not paired; LED1 flashes on mouse activity | SW1 |

Button: a short press turns the LEDs off or on; hold 3 s and release to restart the link.

Open the serial port and type `help` for the commands (`status`, traces, `G <prop>` to read a mouse
property, `unpair`, test commands). To go back to Corsair's firmware, press RESET and flash its `.bin` as in
step 3 above; the mouse reconnects to it with the same pairing.

Checks for the open firmware:

| Check | What it shows |
|---|---|
| `gcc -O2 -o build/test_link_logic.exe tools/test_link_logic.c && build/test_link_logic.exe` | the hardware-free link logic (beacons, acquisition, join, ACK, parsing, record layout) passes its host test |
| `node gates/r9-noflash.mjs` | the firmware writes flash only to the two pairing pages, and never at boot |
| `python tools/rxcheck.py [SECONDS]`, `--status`, `--usb` | link health, a complete status line with battery, USB report rate (board running, mouse on) |
| `python tools/hidcheck.py` | the HID path moves the Windows cursor (injected movement, put back afterwards) |
| `python tools/r5check.py [SECONDS] [--buttons]` | real mouse buttons, wheel and movement arrive (and the board's own button) |

## Repository layout

| Path | What |
|---|---|
| `tools/fetch_firmware.py` | download + verify Corsair's receiver firmware |
| `tools/nrfdfu.py` | minimal Nordic Secure DFU (USB serial) uploader for the Open bootloader |
| `receiver/` | the open receiver firmware (`receiver.ino`; link logic `link_logic.h`, flash writes `record_store.h`, board support `board.h`) |
| `tools/test_link_logic.c`, `tools/rxcheck.py`, `tools/hidcheck.py`, `tools/r5check.py`, `gates/r9-noflash.mjs` | checks for the open firmware (see above) |
| `gates/` | checks for Corsair's firmware on the board: image hashes (`g1`), flash layout (`g2`), USB enumeration (`g3`), iCUE sees the receiver (`g4`), mouse connected wirelessly (`g5`), fetch reproducible (`g8`), pre-publish scan (`g9`), pushed repo matches (`g11`). `g4`/`g5` read iCUE's log and need `logs/flash_time.txt` (`YYYY-MM-DD HH:MM:SS` of your flash) |
| `sniffer/` + `tools/sniff.py`, `align.py`, `crc*.c`, `ble*.py` | the 2.4 GHz sniffer and analysis tools used during the investigation |
| `tools/memdump.py` | reads flash/FICR/UICR through the sniffer firmware's read-only `X` command (we used it to learn the pairing record layout; the dump holds your link key, so keep it private) |
| `tools/re/` | Ghidra scripts (`SeedCortexM.java`, `ExportDecomp.java`) and `annotate_regs.py` (nRF52840 register names) for studying the firmware on your own machine |
| `docs/PROTOCOL.md` | the SLIPSTREAM link as far as we have worked it out: radio settings, frames, sync and join, encryption, reports, side channel, battery over bragi, pairing record, the bootloader's DFU entry |
| `docs/RESEARCH.md` | how we got here |

## License

See [LICENSE](LICENSE). The license covers the code in this repository only, not Corsair's firmware.
