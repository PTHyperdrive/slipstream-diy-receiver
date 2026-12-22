# How the receiver was rebuilt

A write-up of the investigation, including the parts that turned out to be dead ends.

## 1. Radio facts from the FCC filing

FCC ID `2AAFMRGP0075` (HARPOON RGB WIRELESS), test report for the proprietary 2.4 GHz mode:
GFSK, 2403-2480 MHz, 78 channels at 1 MHz spacing, 20 dB bandwidth 2.13 MHz (so 2 Mbps).
The Bluetooth mode is ordinary BLE at 1 Mbps.

## 2. Sniffing (`sniffer/`, `tools/sniff.py`)

An nRF52840 in promiscuous mode (2-byte address matched on the bytes before a real packet's address,
CRC off, fixed 32-byte payload, software CRC checks) found a strong link with access address
`0x2B33323A`, BLE CRC-24 (poly `0x00065B`), BLE whitening and the BLE data-channel map, carrying only
empty link-layer PDUs. It disappeared when the mouse was power-cycled, but it was most likely an
ordinary Bluetooth LE connection rather than SLIPSTREAM itself; this was not settled, because the
firmware route below made it unnecessary. The decoding tools (`align.py`, `extract_pkts.py`,
`crcpair.c`, `blecheck.py`, `blewhiten2.py`, `blemap2.py`) are kept for reference.

## 3. Corsair's firmware server

Corsair's web firmware updater reads `API_URL = https://www.corsair.com/firmware-storage/firmware/public/`
and fetches `mapping.json`, `fw/<device>.json` and `fw/<package>.zip`. The standalone SLIPSTREAM
WIRELESS USB Receiver (`1B1C:1BA6`) maps to `SLIPSTREAMWIRELESS_DONGLE_5.6.126.zip`, which contains
`Cerebro_Dongle_App_v5.6.126.bin` plus a JSON manifest. The image is **not encrypted**:

- Cortex-M vector table, initial SP `0x20040000` (256 KiB RAM: nRF52840), linked at `0x26000`
  (68 string-pointer hits for that base, next best 3), i.e. a Nordic-SDK app on S140 v6.x.
- Calls the SoftDevice (`sd_softdevice_enable`, timeslot API, flash, power) but only one BLE SVC: the
  SLIPSTREAM radio is driven directly (RADIO, PPI, TIMER2, CCM/AAR, USBD all referenced).
- `nrf_sdh_enable_request` passes `nrf_clock_lf_cfg_t {source = XTAL, accuracy = 20 ppm}`.
- Two `fstorage` regions, `0xDD000-0xDE000` and `0xDE000-0xDF000`, below a bootloader at `0xE0000`;
  the only literal pointing at or above `0xE0000` is a read of the bootloader version word at `0xE0200`
  (`gates/g2-layout.mjs` checks all of this, with negative controls).

The mouse firmware (`Mysterio_Mouse_App_v5.0.129.bin`, downloaded by iCUE during the mouse update) is
an nRF52840 S140 app as well, also unencrypted, but signed (RSASSA-PSS-SHA256) in its manifest.

## 4. Flashing and pairing

The board we used is a Pro Micro nRF52840 (nice!nano-style) flashed with the Nordic Open bootloader of
the nRF52840 Dongle (PCA10059). That bootloader takes an unsigned init packet; `tools/nrfdfu.py` builds one
(dfu-cc protobuf, SHA-256 stored little-endian, `sd_req 0xB6`) and sends the image over USB CDC with
SLIP framing. The dongle then enumerates as the genuine receiver and iCUE drives it with its "bragi"
protocol.

iCUE refused to start its pairing wizard ("Start Process" greyed out) until the mouse firmware was
updated: `DeviceFirmware.dll` exports `firmware::utils::cMultipointMajorVersion = 2`, and the mouse ran
0.6.70. After the update to 5.0.129 with the receiver plugged in, iCUE paired them by itself and the
mouse switched to `Wireless` through the receiver as soon as the cable was removed.
