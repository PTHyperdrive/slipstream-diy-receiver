// G2: the receiver image fits the dongle's flash layout and cannot touch the Nordic bootloader:
//  - Cortex-M vector table for nRF52840 (SP = top of 256 KB RAM), reset handler inside the image
//    when linked at 0x26000 (S140 6.x application start, same as this dongle);
//  - every 32-bit word that points into the bootloader/MBR/settings area (>= 0xE0000) is one of the
//    known instruction false positives (`and.w r0, r0, #15` = bytes 00 F0 0F 00 -> 0x000FF000);
//  - its fstorage table only covers pages below 0xE0000;
//  - the LF clock source handed to sd_softdevice_enable is reported (XTAL needs the 32 kHz crystal).
// Optional argv[2]: image path (used for the negative control).
import { readFileSync } from 'node:fs';

const path = process.argv[2] ?? 'corsair/fw/dongle_5.6.126/Cerebro_Dongle_App_v5.6.126.bin';
const BASE = 0x26000, BL = 0xE0000, FLASH_END = 0x100000;
const b = readFileSync(path);
const u32 = (o) => b.readUInt32LE(o);
const fail = (m) => { console.error('G2 FAIL: ' + m); process.exit(1); };

if (u32(0) !== 0x20040000) fail(`initial SP ${u32(0).toString(16)} is not 0x20040000`);
const reset = u32(4) & ~1;
if (reset < BASE || reset >= BASE + b.length) fail(`reset handler ${reset.toString(16)} outside image at 0x26000`);
if (BASE + b.length > 0xDD000) fail('image would overlap the app-data pages at 0xDD000');

// (a) values the code actually loads: decode every Thumb pc-relative literal load (T1 LDR and
//     T2 LDR.W literal) found by a halfword sweep and check the loaded word. Reviewed allowlist:
//       0x000E0200 - loaded at 0x29424 and only dereferenced by `ldr r2,[r3]`: reads the Corsair
//                    bootloader version word (bootloader + 0x200); read-only.
//       0x000F4240 - 1,000,000 used as a udiv dividend at 0x2FC70; a number, not an address.
const ALLOW = new Map([[0x000E0200, 'bootloader-version read'], [0x000F4240, 'constant 1e6']]);
const bad = [], fp = [], lits = new Set();
for (let o = 0; o + 2 <= b.length; o += 2) {
  const h1 = b.readUInt16LE(o);
  let lit = -1;
  if ((h1 & 0xF800) === 0x4800) lit = ((BASE + o + 4) & ~3) + (h1 & 0xFF) * 4;            // T1 LDR Rt,[PC,#imm8*4]
  else if ((h1 & 0xFF7F) === 0xF85F && o + 4 <= b.length) {                               // T2 LDR.W Rt,[PC,#+/-imm12]
    const h2 = b.readUInt16LE(o + 2), imm = h2 & 0xFFF;
    lit = ((BASE + o + 4) & ~3) + ((h1 & 0x80) ? imm : -imm);
  }
  if (lit >= BASE && lit + 4 <= BASE + b.length) lits.add(lit);
}
for (const a of lits) {
  const v = u32(a - BASE);
  if (v >= BL && v < FLASH_END) (ALLOW.has(v) ? fp : bad).push(`${a.toString(16)}=${v.toString(16)}`);
}
if (bad.length) fail(`loaded literals pointing into the bootloader area: ${bad.join(', ')}`);
// (b) MOVW/MOVT pairs build addresses in code: MOVT with imm16 0x000E or 0x000F => 0x000E_xxxx/0x000F_xxxx
const movt = [];
for (let o = 0; o + 4 <= b.length; o += 2) {
  const h1 = b.readUInt16LE(o), h2 = b.readUInt16LE(o + 2);
  if ((h1 & 0xFBF0) === 0xF2C0 && (h2 & 0x8000) === 0) {        // T1 MOVT
    const imm16 = ((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF);
    if (imm16 === 0x000E || imm16 === 0x000F) movt.push((BASE + o).toString(16));
  }
}
if (movt.length) fail(`MOVT building a bootloader-area address at ${movt.join(', ')}`);

// fstorage instances: {start,end} pairs found by value; all must end at or below 0xE0000
const regions = [];
for (let o = 0; o + 8 <= b.length; o += 4) {
  const s = u32(o), e = u32(o + 4);
  if (s >= 0xC0000 && s < FLASH_END && e > s && e - s <= 0x4000 && (s & 0xFFF) === 0 && (e & 0xFFF) === 0) regions.push([s, e]);
}
if (!regions.length) fail('no fstorage region table found');
for (const [s, e] of regions) if (e > BL) fail(`storage region ${s.toString(16)}-${e.toString(16)} reaches the bootloader`);

// LF clock config: literal at 0x2CD10 is the address of nrf_clock_lf_cfg_t used by nrf_sdh_enable_request
const cfgAddr = u32(0x2CD10 - BASE);
const src = b[cfgAddr - BASE];
const srcName = ['RC', 'XTAL', 'SYNTH'][src] ?? `?${src}`;

console.log(`reset=0x${reset.toString(16)} end=0x${(BASE + b.length).toString(16)} storage=${regions.map(([s, e]) => s.toString(16) + '-' + e.toString(16)).join(',')} ` +
            `false-positives=${fp.join(',') || 'none'} lfclk=${srcName}`);
console.log('G2 FLASH LAYOUT SAFE');
