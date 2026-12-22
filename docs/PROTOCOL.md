# SLIPSTREAM receiver internals (work in progress)

Findings from static analysis of the SLIPSTREAM WIRELESS USB Receiver application 5.6.126 (nRF52840,
S140 v6.x app at `0x26000`), cross-checked with the HARPOON RGB WIRELESS mouse application 5.0.129.
Addresses refer to the receiver image as loaded. Method: Ghidra headless decompilation
(`tools/re/SeedCortexM.java`, `tools/re/ExportDecomp.java`) plus register naming from Nordic's
`nrf52840.h` (`tools/re/annotate_regs.py`). No Corsair code is reproduced here.

Status legend: **confirmed** = read directly from register writes; *inferred* = interpretation.

## Radio (link) configuration: `FUN_0002f904` (link init)

| Register | Value | Status / meaning |
|---|---|---|
| `MODE` | `4` | **confirmed**: `Ble_2Mbit` (GFSK 2 Mbit/s; FCC report: 2 Mbps) |
| `TXPOWER` | `4` | **confirmed**: +4 dBm |
| `BASE0` / `PREFIX0` | `0x1D000000` / `0x68` | **confirmed** access-address bytes (base length set by `PCNF1`) |
| alternate `BASE0` / `PREFIX0` | `0xE2000000` / `0x97` (and `PREFIX0 = 0`) | **confirmed** in the link state machine; bitwise complement of the above (*inferred*: second direction or pairing address) |
| `TXADDRESS` / `RXADDRESSES` | `0` / `1` | **confirmed** |
| `CRCCNF` | `0x103` | **confirmed**: 3-byte CRC, address excluded |
| `CRCPOLY` / `CRCINIT` | `0x65B` / `0xFFFFFF` at init, then **`linkID ^ (linkID >> 8)`** (forced to 1 if 0) | **confirmed** (`FUN_000324b4`): BLE CRC-24 polynomial; the CRC seed is per pairing, derived from the 4-byte link ID, so the CRC also filters foreign links |
| `DATAWHITEIV` | never written by the application: reset value `0x40` | **confirmed** (the only `+0x554` store is the start-up FICR-to-TEMP calibration copy): one constant whitening seed on every channel |
| `MODECNF0` | `RU = Fast` | **confirmed** (set in the state machine) |
| `PCNF0` | `0` | **confirmed** (raw disassembly): no S0/LENGTH/S1 fields, 8-bit preamble: **fixed-length packets** |
| `SHORTS` | `0` at init | **confirmed** |
| `PCNF1` | `0x030100FE \| (STATLEN << 8)`, one word per slot direction in the RAM context at `0x20005c7c` | **confirmed** (`FUN_0002fac8`): MAXLEN 254, **BALEN 1** (2-byte access address = base byte + prefix), **big-endian bit order, whitening on**; STATLEN = payload length, **+4 when encrypted** (MIC) |
| `FREQUENCY` | `FUN_0002f72c(ch)`: `ch | (MAP bit kept)`; `ch == 0x60` means "use stored channel" | **confirmed** |

### Channel use: adaptive, not hopping

Each slot's data channel is a fixed context field (`+0x501`, `+0x8FD`, set by `FUN_00031ab0`) (**confirmed**).
Separately, every frame the receiver samples RSSI on a sweep index (`+0x4BD`, stepped by +1 between two
bounds) and feeds `FUN_000330e0`, which keeps exponential per-channel noise/quality averages (arrays for
up to 128 channels) (**confirmed**). *Inferred*: the link stays on one channel and moves to a quieter one
when needed (Corsair's "intelligent frequency shifting"); how a move is announced to the device: to do.

Scheduling: 12 PPI channels tie `TIMER2` compare events to `RADIO.TASKS_TXEN/RXEN/DISABLE` and radio
events back to `TIMER2` captures (**confirmed**). The link state machine `FUN_0003028c` is registered as
the **TIMER2 event handler** (`FUN_0002e954(TIMER2 instance, {16 MHz, 32-bit}, 0x3028d)`, **confirmed**;
not a SoftDevice timeslot callback as first assumed): a two-level switch over states 0-9 that loads
`TIMER2.CC[0]` from a per-state table in RAM (`0x20005108`). Init values: `CC[0] = CC[1] = 0x3200`
(12800 ticks = 0.8 ms at 16 MHz) (**confirmed**).

### Frame / slot structure (`FUN_0002fac8`, `FUN_000347a8`, `FUN_00029e7c`)

The link is a TDMA frame of **1-3 slots** (config block `+0x3D` = slot count, `+0x3E` = the receiver's
slot index, must be smaller) (**confirmed**). Each slot has a descriptor per direction (payload length,
offset, flags); airtime is computed as `(len + 0x15) * 4` us (4 us/byte at 2 Mbit/s) (**confirmed**).
Slot layouts actually used by this receiver are in "Link open and modes" below: single mode is one
21/21-byte slot, multipoint (`FUN_0002a178`) is slot 0 5/5 B plus slots 1-2 21/21 B (**confirmed**).
The library also contains `FUN_00029e7c` (slots 104/27, 5/26, 5/28; frame parameters `0x9C4`, `0x1450`;
per-slot link starts with the 16-byte key, IDs and the constant `0xD9A`), but the receiver never
selects it (**confirmed**: its selector is always 0).

## Encryption

- `FUN_0002feac` enables the **CCM** peripheral: `ENABLE = 2`, `MODE = 0x01010000` (2 Mbit, 8-bit
  length field), `CNFPTR = ctx + 0x6c`, `SCRATCHPTR = ctx + 0x90` (**confirmed**). The CCM config block
  is the BLE link-layer layout (16-byte key, packet counter, direction, 8-byte IV) (*inferred*).
- Each received packet with its "encrypted" flag set waits for `CCM.EVENTS_ENDCRYPT` and records
  `CCM.MICSTATUS` (`FUN_0002f7dc`) (**confirmed**).
- Per packet (state machine `FUN_0003028c`, **confirmed**): `CCM.MODE = 0x01010000` to encrypt (TX) or
  `0x01010001` to decrypt (RX); `INPTR`/`OUTPTR` point at the slot's packet buffers; `SHORTS = 1`
  (key-stream generation chained into crypt).
- **Nonce** (**confirmed** writes): packet counter field `ctx+0x7C` = `(N << 1) | (ctx+0x46 & 1)` with the
  64-bit counter `N` at `ctx+0x20` (high word with carry into `ctx+0x80`); the low bit is a per-slot
  phase flag that also selects one of two slot buffers. Direction byte `ctx+0x84` = `0` on the encrypt
  path and `1` on the decrypt path (*inferred* from that: receiver→device 0, device→receiver 1).
  **IV `ctx+0x85..0x8C` is never written** on either path: the context is zeroed
  (`memset(ctx, 0, 0x12A0)` in `FUN_000347a8`), so the IV is all zeros (**confirmed** by the absence of
  any store).
- Encryption is enabled per link type in `FUN_0002fac8`: flag `ctx+0x34` for types other than 2, and
  `ctx+0x35` (+4-byte MIC) for types 0 and 3 (**confirmed**).
- Both receiver and mouse embed **libhydrogen** (`hydro_kx`, `hydro_pw`, `drbg256`, `sbx256`, and
  `Noise_Npsk0_hydro1`, `Noise_KK_hydro1`, `Noise_XXpsk0+psk3_hydro1`, `Noise_NKpsk0_hydro1`)
  (**confirmed** strings). The radio link does not need it: its CCM key is the 16-byte key from the
  pairing record (see "Link start"). The library belongs to pairing (see "Pairing").
- iCUE's log shows pairing over USB setting a new key on both ends ("Wireless encryption key
  changed", "Pairing finished ... hasKey: true").

## Hardware specific to Corsair's receiver

The original receiver drives an external PA/LNA: `FUN_0002f824`/`FUN_0002f848` write pin masks from the
context (`+0x14`, `+0x18`, `+0x1c`) to `P0.OUTSET`/`OUTCLR` around TX/RX, and `FUN_0002f86c`/`FUN_0002f8b0`
configure a GPIOTE channel for it (**confirmed**). Not needed on a board without a PA/LNA.

The image also contains RF certification test modes: constant/modulated carrier with random
address and payload (`FUN_00028a94`, `FUN_00028c18`, `FUN_00028c5c`) and Nordic Direct Test Mode
(`FUN_0002ab98`/`FUN_0002abf8`: access address `0x71764129`, CRC init `0x555555`) (**confirmed**).

## Packets

- The receive handler `FUN_00033850` dispatches on the **high nibble of the first payload byte**
  (types `0x00`, `0x10`, `0x20`, `0x40`, `0x50`); bit 0 acts as an ACK/sequence flag; types `0x40`/`0x50`
  compare a 2-byte tag with the slot record (**confirmed** structure; *inferred* meanings). A bit-counter
  compare (`RADIO.BCC`) inspects the first payload byte early (**confirmed**).
- The same link code runs in **both roles**: each slot is started with a role flag (`*pbVar ^ 1` in
  `FUN_00029e7c`); `FUN_0003298c` is the receive handler of the other role (**confirmed**). In it the payload
  starts at `buffer + 0x54 + (4 - header_len)` (header length from `ctx+0x127C`), the first payload byte
  carries the packet type in its high nibble (type `0x7` checks a 2-byte tag and can force a link state
  change, *inferred*: sync/control), and in multipoint mode per-slot 4-bit status fields are extracted
  with a per-slot byte index (`ctx+0x1280`) and bit shift (`ctx+0x1283`) (**confirmed**): one packet can
  acknowledge up to 3 devices.
- **Side channel** (`FUN_00032790`, **confirmed**): packets carry a header byte (bit `0x10` toggles) plus 2
  bytes of a fragmented control message. A message starts with `(type << 6) | length`. Type 0 is handed
  to the host side (*inferred*: bragi tunnelled through the receiver). Type 1 is used while pairing
  (details withheld, see "Pairing").

## Input reports from devices (`FUN_00026738`)

Analysis note: callbacks reached only through function pointers were invisible until
`SeedCortexM.java` also seeded every pointer-shaped literal that lands on a `PUSH {.., lr}` (79 extra
functions, 609 in total).

The device report handler is registered through a constant handler table at `0x3E780`
(`[0x26739 report handler, 0x264C1, 0, 0x26CAD, 0x26399, 0, 0, 0x263A5]`) and is called as
`handler(slot, report_type, data)` (**confirmed**). Report payloads (little-endian, **confirmed** field use):

| Type | Layout | Device (*inferred*) |
|---|---|---|
| 1 | buttons `u16`, dX `s16`, dY `s16`, wheel `s8` | mouse |
| 3 | type 1 + `u16` timestamp at offset 7 (latency compensation) | mouse |
| 4 | buttons `u16`, dX `s16`, dY `s16`, wheel `s8`, tilt wheel `s8`, `u16` timestamp at offset 8 | mouse |
| 2 | `data[0] == 1`: 16-byte keyboard report; `data[0] == 2`: 3-byte consumer report | keyboard |
| 5 | 14-byte block stored at `0x20002608` | status (battery?) |

Movement accumulates into globals that `main` turns into USB reports; buttons are kept per slot.
On the USB side, keyboard events become an NKRO report (16 bytes, interface 4) and consumer usages a
3-byte report (**confirmed**).

## Link open and modes (`FUN_00026a54`, `FUN_00029748`, `FUN_000297fc`)

| Mode | Built by | Slots (receiver→device / device→receiver payload) | Period value | Link type |
|---|---|---|---|---|
| single device (record mode ≠ 2) | `FUN_0002a470`, template `.data 0x200020D8` | 1 slot: **21 / 21 B** | `1000` | 3 |
| multipoint (record mode 2) | `FUN_0002a178`, table `0x3EA6C..0x3EA78` | slot 0: 5 / 5 B, slots 1-2: 21 / 21 B | `2000` | 3 |

The single-mode lengths come from the block at `0x3E754` = `{21, 21, 500, 500}` (two payload lengths, two
queue sizes); the multipoint block at `0x3E744` holds only queue sizes. A third layout (`FUN_00029e7c`:
104/5/5 and 27/26/28 B, fixed 7/15-byte reports through `FUN_0002961c`) is library code for another
product: its selector (`FUN_000297fc` first argument) is always 0 in this firmware (**confirmed**).
(**confirmed** values; *inferred*: the period is in microseconds. Each frame holds **two exchanges**
(phase 0/1, see the nonce below), so single mode polls every 500 µs, which matches the `500` stored at
`0x200020A8` for report-latency compensation.) The link is
started by `FUN_00029958(flags, key, linkID, ...)`. The stored record's IDs default to `FFFFFFFF` (`0x3E764`).

## Over-the-air frame (single-device mode)

All **confirmed** from code unless marked.

```
 on air (PCNF0 = 0: no S0/LENGTH/S1; fixed STATLEN; 2-byte address; CRC-24, poly 0x65B)
 +--------+--------+--------+---------------------------------------+-----------+
 | hdr[0] | hdr[1] | hdr[2] | app payload, 21 bytes                 | MIC, 4 B  |
 +--------+--------+--------+---------------------------------------+-----------+
   clear    clear    clear    AES-CCM encrypted (link type 3)        CCM MIC
```

- **STATLEN** = header (3) + payload (21) + MIC (4) = **28 bytes in both directions** (`FUN_0002fac8`:
  receiver→device header = `(slots >> 1) + 3`, device→receiver header = 3, `+4` for link types 0 and 3).
  Airtime `(len + 21) × 4 µs` = 196 µs.
- **Link header, in clear.** After the radio has received the header bits (`RADIO.BCC` match), the
  CPU saves the 3 header bytes and overwrites them with a prepared CCM header so the payload is
  decrypted on the fly; the saved header is put back when CCM finishes (it signals completion by
  clearing the RFU byte, which is preset to 1).
  - `hdr[0]` high nibble = packet type, low nibble = flags (bit 1 = acknowledgement present,
    bit 3 = toggle compared against the expected value, bit 2 = reported back as `0`/`8`; bit 0 = data
    present).
  - `hdr[1..2]`: 2-byte side-channel fragment (types `0x0/0x1/0x2`) or a 2-byte tag (types
    `0x4/0x5/0x6`, receiver side; `0x7`, device side).
  - Receiver-side types: `0x0/0x1/0x2` side channel (`0x2` also resets the reassembly),
    `0x4/0x5/0x6` tag checks for slots 0/1/2, `0xB` join request (moves the slot into the
    connected state), `0xC` stores a 2-byte value per slot, `0xE` channel-quality report.
- **CCM.** `MODE` = `0x01010000` encrypt / `0x01010001` decrypt (8-bit length, 2 Mbit). Key = the
  16-byte pairing key. CCM header (authenticated, not sent) = `S0 0x00`, `LENGTH` = 21 when
  encrypting, 25 (= 21 + MIC) when decrypting. Nonce (nRF52 `CNF` at `ctx+0x6C`):
  - counter = `(N << 1) | phase`, where `N` is a frame counter (32 bits, plus 4 high bits for link
    types 3/4) incremented once per frame, and `phase` (0/1) is the exchange within the frame;
  - direction byte: `0` on the encrypt path set up with the counter, `1` on the decrypt path
    (*inferred*: receiver→device = 0, device→receiver = 1);
  - IV: 8 zero bytes (never written; context zeroed at link start).
- **App payload, device → receiver** (`0x2A8BC`, reached through the single-mode RX op):
  - byte 0: bit 0 = report present; bits 1-5 = side-data length;
  - byte 1: report type (`& 0x7F`, up to 7); bytes 2.. = report, length by type from the table at
    `.data 0x200020F4` = `{0, 7, 16, 9, 10, 14, 15, 2}`;
  - then the side data (bragi messages for iCUE), handed to queue `0x20004748`.
- **App payload, receiver → device** (`FUN_00029558`): byte 0 bits 1-5 = side-data length (bits 0, 6, 7
  kept), then up to 20 bytes of side data from the host.
- So a mouse movement packet decrypts to: `01 01 BB BB XX XX YY YY WW …` (flags, type 1, buttons,
  dX, dY, wheel), as long as no side data is pending (*inferred* from the parser).

## Roles, sync and acquisition (`FUN_00033568`, `FUN_00033ce4`, `FUN_000332f4`, `FUN_0003298c`)

All **confirmed** from code unless marked.

- **Roles.** `ctx+0x1229` = 1 master (the receiver), 2 slave (a device). The same link code runs in both.
- **Addresses by direction:** receiver → device uses `BASE0 0x1D000000 / PREFIX0 0x68` with the
  receiver's packet length; device → receiver uses the complement `0xE2000000 / 0x97` with the per-slot
  length. The address is the same for every link; links are separated by the **CRC init**
  (`linkID ^ (linkID >> 8)`, 1 if zero) and, inside the payload, by the CCM key.
- **Two channels per link.** Phase 0 runs on channel A (`ctx+0x501`), phase 1 on channel B (`ctx+0x8FD`);
  `FREQUENCY` = channel number (2400 + n MHz, `MAP` bit from config). Search range `2..80` (template
  `cfg+0x45/0x46`). Channel `0x60` means "the scan channel" (`0x20005B0E`).
- **Frame counter.** The master starts `N` at a **random** value (64 bits from the RNG, top bits masked)
  and increments it every frame; the device keeps its own copy (`0x200059E8`) and increments it too.
- **Beacon schedule.** Every receiver header carries one control field, chosen from the low byte of `N`
  (`FUN_00033ce4`):

| Condition | `hdr[0]` type | `hdr[1]` | `hdr[2]` |
|---|---|---|---|
| join reply pending for a slot (3 frames) | `0xB` | 0 | slot join tag |
| `N & 0xF == 3` | `0x9` | `N` byte 1 | `N` byte 2 |
| `N & 0xF == 4`, `(N >> 4 & 0xF) < 6` | `0x7` | 2-byte ID of slot `N >> 4` | |
| `N & 0xF == 5` | `0x9` | `N` byte 3 | `N` byte 4 (0 unless wide counter) |
| `N & 0xF == 8`, bit 4 clear (or switch imminent) | `0xA` | scan channel | `N` byte 0 |
| `N & 0xF == 15` | `0xE` | 0 | channel-quality value |
| other odd `N`, switch pending | `0xC` | 2-bit countdown, channel A (7 bits) and channel B (7 bits) packed in 16 bits | |
| other odd `N`, side data pending | `0x0/0x1/0x2` | 2 side-channel bytes | |
| otherwise, normal mode | rotating `0x4` (linkID bytes 0-1), `0x5` (linkID bytes 2-3), `0x6` (the `0xED8A` constant), `0x8` (channel A \| phase << 7, channel B \| 0x80 flag) | | |
| otherwise, pairing mode and `N & 2 == 0` | `0xD` | pairing tag (default `F0 DE`) | |

  The low nibble of `hdr[0]` is overwritten with slot 0's acknowledgement status; with more slots, the
  other slots' nibbles go into the extra header byte (`ctx+0x1280/0x1283` index and shift).
- **Device search** (`FUN_000332f4`): the device listens on one channel and sets evidence bits from
  receiver headers whose fields match its stored values: `0x4` linkID low → bit 0, `0x5` linkID high →
  bit 1, `0x6` constant → bit 2, `0xD` pairing tag → bit 3 (pairing only). When the bits equal the
  required set (`7` normally, `0xF` when pairing; `ctx+0x1228`), the next `0x8` header gives it channels A
  and B and the phase (`hdr[1]` bit 7), and it moves to state 3. If nothing matches for about 4-17
  frames it steps to the next channel (wrapping inside the search range).
- **Learning `N`** (`FUN_0003298c`): from state 3 the device fills `N` from `0xA` (byte 0), `0x9` at
  `N & 0xF == 3` (bytes 1-2) and `0x9` at `N & 0xF == 5` (bytes 3-4), flags `0x10/0x20/0x40` in
  `0x200059F5`; later beacons are compared and mismatches counted. With all three known it can decrypt
  and sends a join request (`0xB`); the receiver answers `0xB` with the slot's tag for 3 frames and both
  sides enter state 4 (connected). Within a 32-frame window the device has everything it needs.
- **Link loss.** Per-slot timers (`ctx+0xE04..0xE10`) are cleared by matching `0x4/0x5/0x6` headers and
  counted up every frame; when they pass `ctx+0x60` the device returns to the search state (2).
- **Channel changes.** The receiver announces new channels with `0xC` and a 2-bit countdown; both sides
  switch when it expires (`0x200059F4`). Per-channel quality is tracked from RSSI and packet loss
  (`0x20005224`), *inferred*: this is the adaptive frequency selection.

### Pairing

The pairing exchange is documented privately and withheld from this repository until the vendor has
been notified. An already-paired device needs none of it: the receiver only has to run the link with
the stored link ID and key.

## Acknowledgement and retransmission (`FUN_000321d4`, `FUN_00031f80`, `FUN_00032070`)

The low nibble of `hdr[0]` is a 1-bit ARQ in the style of the BLE link layer (**confirmed** from both
the building and the checking code; per-slot state at `slot+0xE00..0xE23`, `slot = ctx + n × 0x160`):

| Bit | Name | Meaning |
|---|---|---|
| 0 | heard | the sender received the peer's previous packet (only set when connected); the peer uses it to advance the header side channel by one fragment and to reset its link-loss timer |
| 1 | data | the payload carries data (new or a retransmission) |
| 2 | NESN | next sequence number the sender expects from the peer |
| 3 | SN | sequence number of this payload |

- **Receiving:** with `data` set, the payload is accepted and delivered only when `SN` equals the
  expected value; the expectation then flips. Otherwise it is counted as a duplicate and dropped.
- **Sending:** a new payload takes the peer's last `NESN` as its `SN`. It counts as acknowledged when the
  peer's `NESN` differs from that `SN`; until then it is resent every exchange, up to the per-slot retry
  limit (`cfg+4` = **100** in the single-mode template), then dropped. A retry histogram is kept
  (`0x2000515E`, 19 buckets).
- **After a join** both sides reset: `SN = 0`, peer `NESN = 0`, expected `SN = 1` (`FUN_00032634`).

## Timing (`FUN_0002fac8`, `FUN_0003028c`)

TIMER2 runs at 16 MHz and is loaded per state from two 10-entry tables built in microseconds and scaled
by 16 (receiver `0x200050E0`, device `0x20005108`); the state machine only reads them (**confirmed**).
Values for single-device mode (28-byte packets, period 1000):

| Step | Receiver (µs) | Device (µs) |
|---|---|---|
| 0 | 202: own TX (`(28 + 21) × 4 + 6`) | 76 |
| 1 | 0 | 120: rest of the receiver's packet |
| 2 | 76: turnaround | 202: own TX (`28 × 4 + 90`) |
| 4 | 121: RX window (`28 × 4 + 9`) | |
| 5 | 101: padding to the period | 102: padding |
| **phase** | **500** | **500** |

- The unpadded phase is 448 µs on both sides; the requested period (1000) is split evenly over the two
  phases (**confirmed** arithmetic). Each additional slot adds its RX window plus 51 µs (`A[3]`).
- One frame = phase 0 on channel A + phase 1 on channel B, so a device gets a turn every **500 µs**.
- Link-loss timeout `ctx+0x60` = `1e6 / period` = **1000 frames ≈ 1 s** (**confirmed** value).
- **Measured on air** with the open receiver (fast ramp-up, `TXEN` at the phase edge, TIMER capture of
  the `ADDRESS` event by PPI): the device's access address arrives **257 µs** after our `TXEN` in every
  phase (same value for 10 minutes), and its packet ends 385-415 µs into the phase. That leaves about
  85 µs before the next phase edge, less than one CCM pass on the nRF52840 (~130 µs at the 2 Mbit rate),
  which is why the original decrypts on the fly and why the open receiver arms its next TX before it
  decrypts (below).

## Open receiver (`receiver/`)

`receiver/receiver.ino` implements the receiver side of single-device mode from this document; the
hardware-free logic is in `receiver/link_logic.h` and is checked by `tools/test_link_logic.c`. It reads the
record above at runtime (read-only), so no key or ID is compiled in.

**Confirmed against the real mouse** (HARPOON RGB WIRELESS, firmware 5.0.129, paired by iCUE to the
original receiver): the mouse joins within a second, sets the `heard` bit on every exchange (2000 a
second), its payloads decrypt with counter `2N + phase - 1` and direction 1, and it accepts our payloads
encrypted with the same counter and direction 0. It reports at 2000 Hz (one report per exchange, also
when idle). Link health over 10 minutes: no loss of the link, no late TX, retransmissions at most 2 a
second.

How the open receiver meets the timing: one 500 µs phase per exchange on TIMER1, `TXEN` by PPI at the
phase edge, `DISABLED -> RXEN` turnaround by shortcut. When the device's packet has ended, the CPU first
handles the clear 3-byte header (join, ACK bits), builds the next header and **arms the next TX**
(channel, buffer) by about 395 µs, and only then decrypts the payload (~130 µs), which ends during the next
TX ramp-up. The payload of each TX is encrypted while the radio listens for the reply. Arming after the
decrypt instead made every TX that followed a received packet go out late, on the old channel with the
old buffer, and the device never got past its join request.

Deliberate differences from the original receiver:

- The `0x8` channel beacon is part of the rotation even while no device is connected. The original only
  sends it at `N & 0x1F == 0x18` then, so a searching device that arrives just after that hops away
  (its limit is 34 packets per channel) and has to come back on its next sweep.
- The counter offset (`2N + phase + k`) and the direction bit are found at runtime from the device's MICs
  instead of being fixed, because the exact offset could not be settled from the code alone.
- A repeated join request (the device missed our replies) resets our ARQ bits as well, and our payloads
  carry data only after a non-join packet from the device has shown its real NESN: right after a join it
  expects SN 1, and sending with our reset copy (0) would make it drop the payload while its unchanged
  NESN looked like an acknowledgement.
- No channel changes or multipoint; fixed channels 50 and 76 (`C` command). Pairing is in a separate
  module that is not published yet (see "Pairing"); the public firmware runs an already paired device.
- `unpair` rewrites the record like a factory record of the original firmware (same link ID, fresh key, no
  device); see "Persistent data" for the layout the open receiver writes.
- USB: the nRF52840 has Full-Speed USB only, so a mouse report reaches the PC at most once per 1 ms frame
  (1000 Hz) although the mouse reports 2000 times a second over the air; each USB report carries the sum of
  the radio reports since the last one, so no movement is lost. The main loop has no fixed delay, so a report
  goes out in every frame that has something to send (`W <ms>` measures it: 1000 a second).

### Side-channel messages

Both directions carry a byte stream in the payload's side data (receiver → device: byte 0 bits 1-5 =
length, up to 20 bytes from byte 1; device → receiver: the same length field, the bytes after the report).
The receiver cuts its stream into chunks one payload at a time (`FUN_00029558`, ring at `0x20004A04`) and
reassembles the device's (`FUN_00029b78` → `FUN_0002a6b4`); a payload with side data is sent with the
`data` bit and resent until acknowledged. On the stream (**confirmed** from `FUN_0002a5d0` and
`FUN_0002a6b4`):

- a message is `[type][data...]`, followed by a **CRC-8** over type and data: polynomial `0x31`, initial
  value `0xFF`, no reflection, no final XOR (table at `0x3EAD8`; CRC-8/NRSC-5, check value `0xF7`);
- `0x1B` and `0x17` inside the message or the CRC are sent as `0x1B, ~byte` (`1B E4`, `1B E8`);
- `0x17` ends a frame; the receiver checks that the CRC over message + CRC byte is zero.

Receiver → device messages are sent only from the main loop (`FUN_000263bc(slot, type, data, len)`,
11 call sites, all found by a scan of the image for `BL` instructions): one-byte polls `0x10` (every 10
ticks until answered), `0x11` (every 10 ticks, at most 101 times, until answered), `0x04` (periodic while
a flag is set) and `0x03`, plus `0x0A` with 2 bytes when the set of connected devices changes; the
remaining types are not covered here. Device → receiver messages
are dispatched by `FUN_000264c0` (handler table at `0x3E780`): types `0x00` and `0x02` are copied into
64-byte USB reports for iCUE (interface `0x10` and `8`) after `FUN_00035860` puts the device index
(slot + 1) into the low 3 bits of byte 0 (*inferred*: bragi responses and notifications); `0x03` and
`0x04` set per-slot flags; `0x10` takes one byte 0-7 (stored as 4 when ≤ 4, else 5, with an "answered"
flag) and `0x11` six bytes (two bytes and two 16-bit values, kept until the device disconnects and copied
into the receiver's 15-byte USB report). The open receiver implements the framing and the ARQ (`X <hex>`
sends a message, received ones are logged as `MSG <-`).

**Tried on the real mouse** (open receiver, 2026-12-22): every frame the mouse sent passed the CRC, and
it acted on ours, which also confirms our TX counter and direction (a wrong nonce would have decrypted
to noise):

| Sent | Mouse's answer | Meaning (*inferred* from the answer and the code) |
|---|---|---|
| `10` | `10 04` | version handshake: the mouse reports 4 |
| `04` | `04` | keep-alive, echoed |
| `03` | `03`, then the mouse stops transmitting within a second and the link is lost | sleep request (the original sends it from its USB suspend handling); the mouse stays asleep until it is moved or clicked |
| `11` | none (tried several times, also after `10`) | |

The mouse sends nothing on this stream unprompted (10 minutes of logging). None of these answers carries
the battery level; that is a bragi property, read as described next.

### Bragi over the side channel (battery)

The mouse runs a bragi command processor (the protocol iCUE speaks to Corsair devices over USB) and accepts
its requests on this stream as **side message type `0x01`** followed by the bragi packet; it answers with
side message type `0x02` (**measured** on the real mouse; type `0x0F` instead when the mouse's bragi
answer size is not 64, which this mouse does not use):

```
request  01 | 08 cmd args...        08 = answer wanted (bit 3), low 3 bits = device index 0
answer   02 | 00 cmd status value   value little endian; trailing zero bytes are cut off
measured 01 08 02 0F  ->  02 00 02 00 20 03     battery 0x0320 = 800 = 80.0 %
```

| Command | Request | Answer |
|---|---|---|
| get property | `01 08 02 <prop>` | `02 00 02 <status> <value LE>` |
| set property | `01 08 01 <prop> 00 <value LE32>` | `02 00 01 <status>` |

| Property | Meaning (mouse firmware 5.0.129) |
|---|---|
| `0x0F` | battery level in tenths of a percent (the mouse's percentage × 10, 0..1000) |
| `0x10` | charging state: 1 charging, 2 discharging, 3 fully charged (charger connected and level ≥ 98) |
| `0x11` / `0x12` | USB VID `0x1B1C` / PID `0x1B5E` |
| `0x03` | device mode: 1 hardware, 2 software (iCUE in control); other values switch the device into special states, do not send them |

Notes from the mouse's side of the code:

- The mouse sends each answer through a small queue; when the answer cannot be queued it stops with a
  breakpoint and an endless loop (**confirmed**). The open receiver therefore keeps one request in flight
  and waits for its answer (or 2 s) before the next.
- The original receiver never sends type `0x01` itself (none of the 11 call sites of `FUN_000263bc` does),
  and the device's type `0x00`/`0x02` messages it copies to iCUE's USB interfaces unread.
- A bragi request longer than 64 bytes overruns the mouse's buffer: keep requests short.
- In software mode (property `0x03` = 2) the mouse also pushes property changes unprompted, as side message
  type `0x00` (**measured**: `00 00 01 0F 00 16 03 00 00` right after the mode change, read as property
  `0x000F` = `0x316` = 79.0 %, *inferred* layout `[00][00][01][property LE16][value LE32]`). In hardware mode
  (the default) it sends nothing unprompted.

The open receiver reads the battery level and the charging state 2 s after the mouse connects and every 60 s
after that, and shows them in `status` (`battery=87% discharging`); `G <prop>` reads any property.

## Link start (`FUN_00032564`)

Per slot the start block supplies (**confirmed** copies): the 4-byte **link ID** (to `0x20006e9c`, also the
CRC seed source), a 2-byte value `0x0D9A` (to `ctx+0x1224`), the **16-byte pairing key copied straight into
the CCM key block** (`ctx+0x6C`), the 4-byte per-slot device ID and the 2-byte association tag.

## Persistent data

Record handling (**confirmed**): `FUN_00028fdc` creates the factory record (receiver ID at `+0x0D` =
`FICR.DEVICEID[0] ^ DEVICEID[1]`, a random 16-byte key from the RNG at `+0x1E`, flag `+0x1D = 1`);
`FUN_00028f20` stores it (CRC over 0x7D bytes at `+0x7D`, written to `0xDE000` then `0xDD000`); iCUE's
pairing replaces IDs and key through setters `FUN_00029064`/`FUN_000290a4`; bragi file 5
(`FUN_000286e0`) returns the pairing IDs to the host. `FUN_0002647c` copies IDs and key into the
link configuration (RAM `0x200036cc`-`0x200036fc`).

Two `fstorage` regions, `0xDD000-0xDE000` and `0xDE000-0xDF000` (**confirmed** from the region table at
`0x3FAC4`). A dump of a paired receiver (one HARPOON RGB WIRELESS paired by iCUE) shows the same
0x84-byte record in both regions (primary + backup copy, **confirmed**); `0xDF000` only holds an FDS
data-page header (`DEADC0DE F11E01FE`). The Nordic Open bootloader preserves these pages across
application updates: after flashing another app and restoring the receiver, the mouse reconnected
within a second (**confirmed**). Record layout (values omitted: they include the link key):

| Offset | Size | Content |
|---|---|---|
| `0x00` | 4 | `1`: record version / valid (*inferred*) |
| `0x04` | 3 | receiver firmware version (`5.6.126` as `05 06 7E`) (**confirmed** by value) |
| `0x08` | 4 | link mode: `0` single device, `2` multipoint (`FUN_000291a4`, **confirmed**) |
| `0x0C` | 1 | slot paired flag (returned with the IDs by `FUN_00029044`, **confirmed**) |
| `0x0D` | 4 | link ID: CRC init source and `0x4`/`0x5` beacon value (**confirmed**) |
| `0x11` | 4 | device ID of the single-mode slot: `0x7` beacons and the join tag (**confirmed**) |
| `0x15` | 8 | device IDs of multipoint slots 1-2, all `FF` when unused (`FUN_0002907c`, **confirmed**) |
| `0x1D` | 1 | `1`: key valid (`FUN_00029110`, **confirmed**) |
| `0x1E` | 16 | link key, used as the CCM key as-is (`FUN_00029110` → link start, **confirmed**) |
| `0x37` | ~12 | paired device descriptor incl. USB VID/PID little-endian (`1C 1B` ... `5E 1B` = 1B1C:1B5E) (**confirmed** by value) |
| `0x43` | 16 | paired device serial number, ASCII (= the mouse's USB serial) (**confirmed** by value) |
| `0x53`-`0x83` | | zero padding |

**Writing a record the original firmware accepts** (**confirmed** from `FUN_00028f20`/`FUN_000292e0` and the
dump): the record is 0x84 bytes; the value at `+0x7D` was meant to be a CRC-32 over the first 0x7D bytes, but
the CRC function returns its result instead of storing it through the pointer it is given, so the original
stores the unchanged initial value **0** and its loader compares the stored value with that same 0. The dump
has 0 there. A record with 0 at `+0x7D`, version `1` at `+0x00` and the fields above is therefore taken by
the original firmware as valid; the copy at `0xDE000` is written first, then `0xDD000`. The device list at
`+0x37` is `[length][0x21 0x00][count]` followed by one entry per device (VID u32, PID u16, `2`, serial
length, serial); a factory record has `03 21 00 00`. The open receiver writes records only in this layout,
only to these two pages (`receiver/record_store.h`), and only when the user unpairs or pairs.

## USB side (`FUN_00026e64` = `main`)

USB device `1B1C:1BA6`, version `0x7E0605` (5.6.126) (**confirmed**). The main loop drains three queues
filled by the radio side (items of 0xCA and 0x66 bytes), accumulates buttons, 16-bit X/Y and wheel, and
sends **15-byte reports on USB interface 1**, clamping X/Y to 8 bits for another interface (*inferred*:
boot-protocol mouse) (**confirmed** call `FUN_0003635c(1, &report, 0xF)`).

## Test infrastructure (not the link)

`FUN_00027d04` is Nordic's DTM-over-UART loop (2-byte commands from UARTE0, **confirmed**);
`FUN_00027de8` puts a pull-up on P1.13 (*inferred*: factory test strap).

## The dongle's bootloader: DFU entry (measured)

The Nordic Open USB bootloader of the nRF52840 Dongle (PCA10059), as flashed on our board, a Pro Micro
nRF52840 (dumped read-only with the open receiver's `B` command,
`0xE0000-0xFDFFF`) enters DFU only after a **pin reset** (`RESETREAS.RESETPIN`) or when the application is
not valid: the function where the GPREGRET/buttonless checks of Nordic's `dfu_enter_check()` would be
(`0xE5414`) is `return 0`, nothing in the image reads `GPREGRET` (`0x4000051C`) and nothing compares with
`0xB1`. The application cannot start DFU by itself, so flashing always takes a pin reset: the RESET
button, or RST shorted to GND on a board without one (DFU then stays open for minutes). Earlier occasional successes of a GPREGRET reboot coincided with RESET
presses.

## To do

1. ~~`PCNF0`/`PCNF1` and the packet header~~ (done: no S0/LENGTH/S1, fixed 28-byte packets, 3-byte clear
   header).
2. ~~Channel scheme~~, ~~slot timing~~ (done); alignment on air to within a few µs.
3. ~~HID report format~~, ~~frame layout~~, ~~sync/acquisition~~, ~~ACK/retransmission~~ (done).
4. ~~Where `hydro_kx` is used~~ (pairing, withheld); ~~CCM key/IV~~ (done: key = pairing key, IV zero).
5. ~~Dump `0xDD000-0xDFFFF` from a paired receiver~~ done (`tools/memdump.py` + the sniffer firmware's
   read-only `X <addr> <len>` command); confirm field meanings from the code that reads the record.
6. ~~How the pairing ID / key feed the link~~ (done: linkID → CRC init and `0x4/0x5` beacons, key → CCM).
7. ~~Confirm against the real mouse~~ (done: the open receiver is joined by the paired mouse and
   delivers its reports; see Open receiver).
8. ~~What the device answers to the `0x10`/`0x11` polls, and where the battery level travels~~ (done:
   "Side-channel messages", "Bragi over the side channel").
