# slipstream-diy-receiver: rebuild a lost Corsair SLIPSTREAM receiver on an nRF52840 dongle

Lost the 2.4 GHz USB receiver of your **Corsair HARPOON RGB WIRELESS** mouse? The original SLIPSTREAM
WIRELESS USB Receiver is a Nordic **nRF52840** running a Nordic-SDK application, and Corsair publishes
that application, unencrypted, on its own firmware server. This project lets you put it on a cheap
**Nordic nRF52840 Dongle (PCA10059)** and pair your mouse to it with iCUE, exactly like a genuine receiver.

> **No Corsair code is in this repository.** `tools/fetch_firmware.py` downloads the receiver firmware
> from Corsair's public server on *your* machine and verifies it against pinned SHA-512 hashes.
> Use it only to restore your own device. This project is not affiliated with or endorsed by Corsair;
> CORSAIR, iCUE, SLIPSTREAM and HARPOON are Corsair trademarks. Flashing is at your own risk.

## What you get

- The dongle enumerates as **`1B1C:1BA6` "CORSAIR SLIPSTREAM WIRELESS USB Receiver"**.
- iCUE recognises it as a **SLIPSTREAM WIRELESS DONGLE** and pairs the mouse to it.
- The mouse then runs wirelessly through it (`HARPOON RGB WIRELESS ... -> Wireless` in the iCUE log).

Tested end to end with a HARPOON RGB WIRELESS (RGP0075). Other mice/keyboards from the same
SLIPSTREAM generation (iCUE "MultipointMode_2" devices) may work too: reports welcome.

## Requirements

| Item | Why |
|---|---|
| nRF52840 board with the **Nordic Open USB DFU bootloader** (USB `1915:521F` in DFU mode), e.g. the Nordic nRF52840 Dongle PCA10059 | `tools/nrfdfu.py` speaks that bootloader's DFU protocol |
| **SoftDevice S140 v6.1.x** already on the board (app area starts at `0x26000`) | Corsair's application is linked at `0x26000` and calls the SoftDevice |
| **32.768 kHz crystal** on the board | the firmware starts the low-frequency clock from the crystal (PCA10059 has one) |
| Bootloader at `0xE0000` or higher | the firmware stores pairing data at `0xDD000`-`0xDFFFF` |
| Python 3.9+ with `pyserial` (`pip install pyserial`), optional Node.js 18+ for the checks | tools |
| Windows + Corsair iCUE 5 | pairing |

A factory-fresh PCA10059 may not have S140 v6.1.x installed. Install it first (for example with
Nordic's `nrfutil`: SoftDevice `s140_nrf52_6.1.1_softdevice.hex`, FWID `0xB6`); this step is not
automated or tested here yet.

## Build your receiver

Run everything from the repository root.

```bash
pip install pyserial

# 1. Download Corsair's receiver firmware from Corsair and verify it (writes corsair/fw/, ignored by git)
python tools/fetch_firmware.py

# 2. Optional static checks: hashes, flash layout, no pointers into the bootloader
node gates/g1-image.mjs
node gates/g2-layout.mjs

# 3. Put the dongle in DFU mode (press its RESET button: the red LED pulses) and flash.
#    Button-entered DFU only lasts a few seconds, so start the tool first and let it wait.
python tools/nrfdfu.py --bin corsair/fw/dongle_5.6.126/Cerebro_Dongle_App_v5.6.126.bin --base 0x26000 --wait 120
```

After a few seconds the dongle re-enumerates as **CORSAIR SLIPSTREAM WIRELESS USB Receiver**.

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
  on this board it would leave the dongle in Nordic DFU mode. Just flash the application again.
- To go back to anything else, press RESET to enter Nordic DFU and flash another application. The
  bootloader runs before any application, so this does not depend on what is flashed. DFU entered by
  button only lasts a few seconds on our dongle, which is why `nrfdfu.py --wait` polls for it.

## Repository layout

| Path | What |
|---|---|
| `tools/fetch_firmware.py` | download + verify Corsair's receiver firmware |
| `tools/nrfdfu.py` | minimal Nordic Secure DFU (USB serial) uploader for the Open bootloader |
| `gates/` | checks: image hashes (`g1`), flash layout (`g2`), USB enumeration (`g3`), iCUE sees the receiver (`g4`), mouse connected wirelessly (`g5`), fetch reproducible (`g8`), pre-publish scan (`g9`), pushed repo matches (`g11`). `g4`/`g5` read iCUE's log and need `logs/flash_time.txt` (`YYYY-MM-DD HH:MM:SS` of your flash) |
| `sniffer/` + `tools/sniff.py`, `align.py`, `crc*.c`, `ble*.py` | the 2.4 GHz sniffer and analysis tools used during the investigation |
| `docs/RESEARCH.md` | how we got here |

## License

See [LICENSE](LICENSE). The license covers the code in this repository only, not Corsair's firmware.
