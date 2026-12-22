// HarpoonRx sniffer v2
// Promiscuous 2.4 GHz GFSK sniffer for an nRF52840 (Adafruit nRF52 Arduino core, raw RADIO registers,
// SoftDevice left disabled). Target: Corsair Harpoon RGB Wireless "Slipstream" link
// (FCC 2AAFMRGP0075: GFSK, 2 Mbps, 2403-2480 MHz, 78 channels at 1 MHz).
//
// Trick (Goodspeed / MouseJack): use a 2-byte radio address that matches the bytes that come just
// before a real packet's address (carrier-ramp fill byte + the real preamble), with CRC off and a
// fixed 32-byte payload. The "payload" then holds the real address, control field, payload and CRC,
// and the firmware checks Enhanced ShockBurst / ShockBurst CRCs over it in software.
//
// Output lines (USB serial, 115200 is ignored by USB CDC):
//   ESB  ch=.. r=-.. p=.. a=<addr> len=.. pid=.. na=.. crc=16|8 d=<payload>   Enhanced ShockBurst hit
//   SB   ch=.. r=-.. p=.. k=<addr+payload bytes> raw=<bytes>                   plain ShockBurst (CRC16) hit
//   RAW  ch=.. r=-.. p=.. <32 bytes>                                           strong capture (RSSI filter)
//   SWP  #n pat=.. syncs=.. drop=.. strong=ch:count,...                        sweep summary
// Commands (one per line): s | c <ch> | r <lo> <hi> | d <ms> | t <dBm,0=off> | b <1|2> | m <1|2>
//                          | p <0..3|-1> | ?

//
// v2 link mode (hardware BLE 2M receiver; Slipstream turned out to be a BLE link layer):
//   L <ci>        listen on BLE data channel index ci (0..36) with the link's AA / CRC init / whitening
//   H             hop-scan: cycle ci 0..36, cfgDwell ms each
//   A <hex>       access address (default 2B33323A)      I <hex>   CRC init (default B0F2BD)
//   P             back to promiscuous mode
//   LL t=<us> ci=.. r=-.. crc=1|0 h=<hdr0> len=.. d=<payload>      one received link-layer PDU
//   LLS ci=.. ok=.. bad=..                                         2 s statistics

#include <Arduino.h>
#include <Adafruit_TinyUSB.h>   // USB CDC "Serial" lives in the bundled TinyUSB library

#define PKT_LEN   32
#define RING_LEN  64            // power of two

struct RxPkt { uint8_t d[PKT_LEN]; uint8_t ch, match, rssi, pat; };

static uint8_t rxbuf[PKT_LEN];
static RxPkt ring[RING_LEN];
static volatile uint8_t rbHead = 0, rbTail = 0;
static volatile uint32_t syncCount = 0, dropCount = 0;
static volatile uint8_t curCh = 3, curPat = 0;

// ---------------- config
static uint8_t  cfgRate2M = 1;          // 1 = 2 Mbps, 0 = 1 Mbps
static uint8_t  cfgLo = 3, cfgHi = 80;  // FREQUENCY = 2400 + n MHz
static uint16_t cfgDwell = 40;          // ms per channel while sweeping
static int16_t  cfgFixed = -1;          // fixed channel, -1 = sweep
static uint8_t  cfgRawThr = 55;         // print RAW when RSSI >= -cfgRawThr dBm; 0 = off
static uint8_t  cfgBalen = 1;           // base address bytes: 1 -> 2-byte match pattern, 2 -> 3-byte
static int8_t   cfgPatLock = -1;        // -1 = rotate pattern on logical address 0 every sweep

// ---------------- link mode state
static volatile uint8_t linkMode = 0;   // 0 = promiscuous, 1 = BLE link on fixed ci, 2 = BLE link hop-scan
static uint32_t cfgAA = 0x2B33323A;
static uint32_t cfgCrcInit = 0xB0F2BD;
static volatile uint8_t curCi = 0;
static uint8_t cfgCi = 0;
static uint8_t blebuf[2 + 255];
struct LlPkt { uint32_t t; uint8_t ci, rssi, crcok, len; uint8_t d[2 + 48]; };
#define LLRING 32
static LlPkt llring[LLRING];
static volatile uint8_t llHead = 0, llTail = 0;
static volatile uint32_t llOk = 0, llBad = 0, llDrop = 0;

// Logical address 0 (BASE0 + AP0) rotates through these {fill, last} pairs.
// Logical addresses 1 and 2 always listen for fill 0x00 + 0xAA / 0x55.
static const uint8_t ROT[][2] = { {0xFF, 0xAA}, {0xFF, 0x55}, {0xAA, 0xAA}, {0x55, 0x55} };
#define NROT 4

static uint8_t rev8(uint8_t b) {
  b = (uint8_t)((b & 0xF0) >> 4 | (b & 0x0F) << 4);
  b = (uint8_t)((b & 0xCC) >> 2 | (b & 0x33) << 2);
  b = (uint8_t)((b & 0xAA) >> 1 | (b & 0x55) << 1);
  return b;
}

// Address bytes go on air LSBit first, from the least significant used BASE byte upward, then the
// prefix. All fill bytes are equal, so only the bit reversal matters.
static uint32_t mkBase(uint8_t fill) {
  uint32_t b = 0;
  for (uint8_t i = 0; i < cfgBalen; i++) b |= (uint32_t)rev8(fill) << (24 - 8 * i);
  return b;
}

static void patternName(uint8_t match, uint8_t pat, char* out) {
  uint8_t fill, last;
  if (match == 0) { fill = ROT[pat][0]; last = ROT[pat][1]; }
  else            { fill = 0x00; last = (match == 1) ? 0xAA : 0x55; }
  if (cfgBalen == 1) sprintf(out, "%02X%02X", fill, last);
  else               sprintf(out, "%02X%02X%02X", fill, fill, last);
}

// ---------------- radio
extern "C" void RADIO_IRQHandler(void) {
  if (NRF_RADIO->EVENTS_END && linkMode) {
    NRF_RADIO->EVENTS_END = 0;
    (void)NRF_RADIO->EVENTS_END;
    uint8_t ok = (uint8_t)(NRF_RADIO->CRCSTATUS & 1);
    if (ok) llOk++; else llBad++;
    uint8_t h = llHead, n = (uint8_t)((h + 1) & (LLRING - 1));
    if (n == llTail) { llDrop++; return; }
    LlPkt& p = llring[h];
    p.t = NRF_TIMER2->CC[0];
    p.ci = curCi; p.rssi = (uint8_t)NRF_RADIO->RSSISAMPLE; p.crcok = ok; p.len = blebuf[1];
    uint8_t cp = (uint8_t)(2 + (blebuf[1] > 48 ? 48 : blebuf[1]));
    memcpy(p.d, blebuf, cp);
    llHead = n;
    return;
  }
  if (NRF_RADIO->EVENTS_END) {
    NRF_RADIO->EVENTS_END = 0;
    (void)NRF_RADIO->EVENTS_END;
    syncCount++;
    uint8_t h = rbHead, n = (uint8_t)((h + 1) & (RING_LEN - 1));
    if (n == rbTail) { dropCount++; return; }
    memcpy(ring[h].d, rxbuf, PKT_LEN);
    ring[h].ch = curCh;
    ring[h].match = (uint8_t)NRF_RADIO->RXMATCH;
    ring[h].rssi = (uint8_t)NRF_RADIO->RSSISAMPLE;
    ring[h].pat = curPat;
    rbHead = n;
  }
}

static void radioDisable() {
  NRF_RADIO->SHORTS = 0;
  NRF_RADIO->EVENTS_DISABLED = 0;
  NRF_RADIO->TASKS_DISABLE = 1;
  while (!NRF_RADIO->EVENTS_DISABLED) {}
  NRF_RADIO->EVENTS_DISABLED = 0;
}

static void radioConfig() {
  radioDisable();
  NRF_RADIO->MODE = cfgRate2M ? RADIO_MODE_MODE_Nrf_2Mbit : RADIO_MODE_MODE_Nrf_1Mbit;
  NRF_RADIO->MODECNF0 = (RADIO_MODECNF0_RU_Fast << RADIO_MODECNF0_RU_Pos);
  NRF_RADIO->PCNF0 = (RADIO_PCNF0_PLEN_8bit << RADIO_PCNF0_PLEN_Pos);
  NRF_RADIO->PCNF1 = ((uint32_t)PKT_LEN << RADIO_PCNF1_MAXLEN_Pos) |
                     ((uint32_t)PKT_LEN << RADIO_PCNF1_STATLEN_Pos) |
                     ((uint32_t)cfgBalen << RADIO_PCNF1_BALEN_Pos) |
                     (RADIO_PCNF1_ENDIAN_Big << RADIO_PCNF1_ENDIAN_Pos) |
                     (RADIO_PCNF1_WHITEEN_Disabled << RADIO_PCNF1_WHITEEN_Pos);
  NRF_RADIO->CRCCNF = 0;
  NRF_RADIO->PACKETPTR = (uint32_t)rxbuf;
  NRF_RADIO->BASE0 = mkBase(ROT[curPat][0]);
  NRF_RADIO->BASE1 = mkBase(0x00);
  NRF_RADIO->PREFIX0 = ((uint32_t)rev8(0x55) << 16) | ((uint32_t)rev8(0xAA) << 8) | rev8(ROT[curPat][1]);
  NRF_RADIO->PREFIX1 = 0;
  NRF_RADIO->RXADDRESSES = 0x07;
  NRF_RADIO->INTENCLR = 0xFFFFFFFF;
  NRF_RADIO->INTENSET = RADIO_INTENSET_END_Msk;
}

static void radioStart(uint8_t ch) {
  radioDisable();
  curCh = ch;
  NRF_RADIO->FREQUENCY = ch;
  NRF_RADIO->EVENTS_READY = 0;
  NRF_RADIO->EVENTS_ADDRESS = 0;
  NRF_RADIO->EVENTS_END = 0;
  NRF_RADIO->SHORTS = RADIO_SHORTS_READY_START_Msk | RADIO_SHORTS_END_START_Msk |
                      RADIO_SHORTS_ADDRESS_RSSISTART_Msk;
  NRF_RADIO->TASKS_RXEN = 1;
}

// ---------------- BLE link mode radio setup
static uint8_t ciToFreq(uint8_t ci) {
  if (ci <= 10) return (uint8_t)(4 + 2 * ci);
  if (ci <= 36) return (uint8_t)(28 + 2 * (ci - 11));
  return ci == 37 ? 2 : (ci == 38 ? 26 : 80);
}

static void bleConfig() {
  radioDisable();
  NRF_RADIO->MODE = RADIO_MODE_MODE_Ble_2Mbit;
  NRF_RADIO->MODECNF0 = (RADIO_MODECNF0_RU_Fast << RADIO_MODECNF0_RU_Pos);
  NRF_RADIO->PCNF0 = (1UL << RADIO_PCNF0_S0LEN_Pos) | (8UL << RADIO_PCNF0_LFLEN_Pos) |
                     (RADIO_PCNF0_PLEN_16bit << RADIO_PCNF0_PLEN_Pos);
  NRF_RADIO->PCNF1 = (255UL << RADIO_PCNF1_MAXLEN_Pos) | (0UL << RADIO_PCNF1_STATLEN_Pos) |
                     (3UL << RADIO_PCNF1_BALEN_Pos) | (RADIO_PCNF1_ENDIAN_Little << RADIO_PCNF1_ENDIAN_Pos) |
                     (RADIO_PCNF1_WHITEEN_Enabled << RADIO_PCNF1_WHITEEN_Pos);
  NRF_RADIO->BASE0 = cfgAA << 8;
  NRF_RADIO->PREFIX0 = (cfgAA >> 24) & 0xFF;
  NRF_RADIO->RXADDRESSES = 1;
  NRF_RADIO->CRCCNF = (RADIO_CRCCNF_LEN_Three << RADIO_CRCCNF_LEN_Pos) |
                      (RADIO_CRCCNF_SKIPADDR_Skip << RADIO_CRCCNF_SKIPADDR_Pos);
  NRF_RADIO->CRCPOLY = 0x00065B;
  NRF_RADIO->CRCINIT = cfgCrcInit & 0xFFFFFF;
  NRF_RADIO->PACKETPTR = (uint32_t)blebuf;
  NRF_RADIO->TIFS = 150;
  NRF_RADIO->INTENCLR = 0xFFFFFFFF;
  NRF_RADIO->INTENSET = RADIO_INTENSET_END_Msk;
}

static void bleStart(uint8_t ci) {
  radioDisable();
  curCi = ci;
  NRF_RADIO->FREQUENCY = ciToFreq(ci);
  NRF_RADIO->DATAWHITEIV = ci & 0x3F;
  NRF_RADIO->EVENTS_END = 0;
  NRF_RADIO->SHORTS = RADIO_SHORTS_READY_START_Msk | RADIO_SHORTS_END_START_Msk |
                      RADIO_SHORTS_ADDRESS_RSSISTART_Msk;
  NRF_RADIO->TASKS_RXEN = 1;
}

// ---------------- CRC helpers (on-air bit order, MSBit first)
static inline uint8_t bitAt(const uint8_t* b, uint16_t i) { return (b[i >> 3] >> (7 - (i & 7))) & 1; }

static uint32_t readBits(const uint8_t* b, uint16_t pos, uint8_t n) {
  uint32_t v = 0;
  for (uint8_t k = 0; k < n; k++) v = (v << 1) | bitAt(b, pos + k);
  return v;
}

static uint16_t crc16Bits(const uint8_t* b, uint16_t nbits) {
  uint16_t c = 0xFFFF;
  for (uint16_t i = 0; i < nbits; i++) {
    c ^= (uint16_t)bitAt(b, i) << 15;
    c = (c & 0x8000) ? (uint16_t)((c << 1) ^ 0x1021) : (uint16_t)(c << 1);
  }
  return c;
}

static uint8_t crc8Bits(const uint8_t* b, uint16_t nbits) {
  uint8_t c = 0xFF;
  for (uint16_t i = 0; i < nbits; i++) {
    c ^= (uint8_t)(bitAt(b, i) << 7);
    c = (c & 0x80) ? (uint8_t)((c << 1) ^ 0x07) : (uint8_t)(c << 1);
  }
  return c;
}

// ---------------- hit bookkeeping (stops random CRC matches from flooding the log)
struct Seen { uint8_t kind, alen, addr[5]; uint16_t count; uint32_t last; };
static Seen seen[24];

static uint16_t bumpSeen(uint8_t kind, uint8_t alen, const uint8_t* addr) {
  uint32_t now = millis();
  int freeSlot = -1, oldest = 0;
  for (int i = 0; i < 24; i++) {
    if (seen[i].count && seen[i].kind == kind && seen[i].alen == alen && !memcmp(seen[i].addr, addr, alen)) {
      seen[i].count++; seen[i].last = now; return seen[i].count;
    }
    if (!seen[i].count && freeSlot < 0) freeSlot = i;
    if (seen[i].last < seen[oldest].last) oldest = i;
  }
  int s = freeSlot >= 0 ? freeSlot : oldest;
  seen[s].kind = kind; seen[s].alen = alen; memcpy(seen[s].addr, addr, alen);
  seen[s].count = 1; seen[s].last = now;
  return 1;
}

static void hexTo(char* out, const uint8_t* b, uint8_t n) {
  static const char H[] = "0123456789ABCDEF";
  for (uint8_t i = 0; i < n; i++) { out[2 * i] = H[b[i] >> 4]; out[2 * i + 1] = H[b[i] & 15]; }
  out[2 * n] = 0;
}

static uint16_t strongCnt[101];
static uint32_t sweepNo = 0, sweepSyncStart = 0;

static void processPacket(const RxPkt& p) {
  char pat[8], hx[2 * PKT_LEN + 1], ad[11];
  patternName(p.match, p.pat, pat);
  bool strong = cfgRawThr && p.rssi <= cfgRawThr;
  if (strong && p.ch <= 100) strongCnt[p.ch]++;

  // 1) Enhanced ShockBurst: addr(3..5) + PCF(6-bit len, 2-bit PID, 1-bit no-ack) + payload + CRC16/CRC8
  for (uint8_t a = 5; a >= 3; a--) {
    uint16_t pos = a * 8;
    uint8_t len = (uint8_t)readBits(p.d, pos, 6);
    if (len > 32) continue;
    uint16_t total = pos + 9 + len * 8;
    uint8_t crcBits = 0;
    if (total + 16 <= PKT_LEN * 8 && crc16Bits(p.d, total) == readBits(p.d, total, 16)) crcBits = 16;
    else if (total + 8 <= PKT_LEN * 8 && crc8Bits(p.d, total) == readBits(p.d, total, 8)) crcBits = 8;
    if (!crcBits) continue;
    uint16_t n = bumpSeen(crcBits == 16 ? 1 : 2, a, p.d);
    if (crcBits == 8 && n < 3) continue;          // CRC8 alone is too weak: need repeats
    uint8_t pl[32];
    for (uint8_t i = 0; i < len; i++) pl[i] = (uint8_t)readBits(p.d, pos + 9 + i * 8, 8);
    hexTo(ad, p.d, a); hexTo(hx, pl, len);
    Serial.printf("ESB ch=%u r=-%u p=%s a=%s len=%u pid=%u na=%u crc=%u n=%u d=%s\n", p.ch, p.rssi, pat, ad,
                  len, (unsigned)readBits(p.d, pos + 6, 2), (unsigned)readBits(p.d, pos + 8, 1), crcBits, n, hx);
    return;
  }

  // 2) Plain ShockBurst (no PCF, static length): CRC16 over bytes [0,k) == bytes k,k+1
  uint16_t c = 0xFFFF;
  for (uint8_t i = 0; i + 2 < PKT_LEN; i++) {
    uint8_t b = p.d[i];
    for (uint8_t k = 0; k < 8; k++) {
      c ^= (uint16_t)((b >> (7 - k)) & 1) << 15;
      c = (c & 0x8000) ? (uint16_t)((c << 1) ^ 0x1021) : (uint16_t)(c << 1);
    }
    uint8_t klen = i + 1;
    if (klen >= 4 && c == (uint16_t)((p.d[klen] << 8) | p.d[klen + 1])) {
      uint16_t n = bumpSeen(3, 3, p.d);             // key on first 3 bytes
      if (n < 2 && !strong) return;
      hexTo(ad, p.d, klen > 10 ? 10 : klen); hexTo(hx, p.d, PKT_LEN);
      Serial.printf("SB ch=%u r=-%u p=%s k=%u n=%u head=%s raw=%s\n", p.ch, p.rssi, pat, klen, n, ad, hx);
      return;
    }
  }

  // 3) Strong but unrecognised: dump raw so framing can be worked out by hand
  if (strong) {
    hexTo(hx, p.d, PKT_LEN);
    Serial.printf("RAW ch=%u r=-%u p=%s %s\n", p.ch, p.rssi, pat, hx);
  }
}

static void printStatus() {
  Serial.printf("CFG rate=%uM ch=%u..%u dwell=%ums fixed=%d rawthr=-%u balen=%u patlock=%d syncs=%lu drop=%lu\n",
                cfgRate2M ? 2 : 1, cfgLo, cfgHi, cfgDwell, cfgFixed, cfgRawThr, cfgBalen, cfgPatLock,
                (unsigned long)syncCount, (unsigned long)dropCount);
}

static void endSweep() {
  char buf[400]; int o = 0;
  for (int ch = 0; ch <= 100 && o < 360; ch++)
    if (strongCnt[ch]) o += snprintf(buf + o, sizeof(buf) - o, "%s%d:%u", o ? "," : "", ch, strongCnt[ch]);
  buf[o] = 0;
  char pat[8]; patternName(0, curPat, pat);
  Serial.printf("SWP #%lu pat0=%s syncs=%lu drop=%lu strong=%s\n", (unsigned long)sweepNo, pat,
                (unsigned long)(syncCount - sweepSyncStart), (unsigned long)dropCount, o ? buf : "-");
  memset(strongCnt, 0, sizeof(strongCnt));
  sweepSyncStart = syncCount;
  sweepNo++;
  if (cfgPatLock < 0) { curPat = (uint8_t)((curPat + 1) % NROT); radioConfig(); }
}

// ---------------- serial commands
static char cmdBuf[48];
static uint8_t cmdLen = 0;
static uint32_t chStart = 0, lastStat = 0;

static void printLinkStatus() {
  Serial.printf("LINK mode=%s ci=%u freq=24%02u AA=%08lX CRCINIT=%06lX dwell=%ums\n",
                linkMode == 2 ? "hop-scan" : "fixed", curCi, ciToFreq(curCi),
                (unsigned long)cfgAA, (unsigned long)cfgCrcInit, cfgDwell);
}

static void startLink(uint8_t mode, uint8_t ci) {
  radioDisable();
  linkMode = mode;
  llHead = llTail = 0;
  bleConfig();
  bleStart(ci);
  chStart = lastStat = millis();
  printLinkStatus();
}

static void applyAndRestart() {
  radioDisable();
  linkMode = 0;
  radioConfig();
  radioStart(cfgFixed >= 0 ? (uint8_t)cfgFixed : cfgLo);
  chStart = millis();
  printStatus();
}

static void runCmd(char* s) {
  int a = 0, b = 0;
  switch (s[0]) {
    case 's': cfgFixed = -1; break;
    case 'c': if (sscanf(s + 1, "%d", &a) == 1 && a >= 0 && a <= 100) cfgFixed = a; break;
    case 'r': if (sscanf(s + 1, "%d %d", &a, &b) == 2 && a >= 0 && b <= 100 && a <= b) { cfgLo = a; cfgHi = b; } break;
    case 'd': if (sscanf(s + 1, "%d", &a) == 1 && a >= 1 && a <= 60000) cfgDwell = a; break;
    case 't': if (sscanf(s + 1, "%d", &a) == 1) cfgRawThr = (uint8_t)abs(a); break;
    case 'b': if (sscanf(s + 1, "%d", &a) == 1 && (a == 1 || a == 2)) cfgBalen = a; break;
    case 'm': if (sscanf(s + 1, "%d", &a) == 1 && (a == 1 || a == 2)) cfgRate2M = (a == 2); break;
    case 'p': if (sscanf(s + 1, "%d", &a) == 1 && a >= -1 && a < NROT) { cfgPatLock = a; if (a >= 0) curPat = a; } break;
    case 'L': if (sscanf(s + 1, "%d", &a) == 1 && a >= 0 && a <= 39) { cfgCi = a; startLink(1, cfgCi); } return;
    case 'H': startLink(2, 0); return;
    case 'A': { unsigned long v; if (sscanf(s + 1, "%lx", &v) == 1) cfgAA = v;
                if (linkMode) startLink(linkMode, curCi); else printStatus(); return; }
    case 'I': { unsigned long v; if (sscanf(s + 1, "%lx", &v) == 1) cfgCrcInit = v & 0xFFFFFF;
                if (linkMode) startLink(linkMode, curCi); else printStatus(); return; }
    case 'P': break;
    case 'X': { // read-only memory dump: X <hexaddr> <len>  -> "MEM <addr> <32 bytes hex>" lines, then "MEMEND"
      unsigned long addr = 0, len = 0;
      if (sscanf(s + 1, "%lx %lu", &addr, &len) == 2 && len > 0 && len <= 0x10000 &&
          ((addr < 0x100000 && addr + len <= 0x100000) ||                       // flash
           (addr >= 0x10000000 && addr + len <= 0x10002000) ||                  // FICR / UICR
           (addr >= 0x20000000 && addr + len <= 0x20040000))) {                 // RAM
        char hx[65];
        for (unsigned long o = 0; o < len; o += 32) {
          uint8_t n = (uint8_t)((len - o) < 32 ? (len - o) : 32);
          hexTo(hx, (const uint8_t*)(addr + o), n);
          Serial.printf("MEM %08lX %s\n", addr + o, hx);
          if ((o & 0x3FF) == 0x3E0) delay(2);                                    // let USB drain
        }
        Serial.println("MEMEND");
      } else {
        Serial.println("ERR X <hexaddr> <len>: flash, FICR/UICR or RAM, len 1..65536");
      }
      return;
    }
    case 'U':   // reboot into the Nordic open DFU bootloader (it wants GPREGRET = 0xB1, not Adafruit's 0x4E)
      Serial.println("DFU reboot");
      Serial.flush();
      delay(100);
      radioDisable();
      NRF_POWER->GPREGRET = 0xB1;
      NVIC_SystemReset();
      return;
    case '?': if (linkMode) printLinkStatus(); else printStatus(); return;
    default: Serial.printf("ERR unknown command '%s'\n", s); return;
  }
  applyAndRestart();
}

static void handleSerial() {
  while (Serial.available()) {
    char ch = (char)Serial.read();
    if (ch == '\r' || ch == '\n') {
      if (cmdLen) { cmdBuf[cmdLen] = 0; runCmd(cmdBuf); cmdLen = 0; }
    } else if (cmdLen < sizeof(cmdBuf) - 1) {
      cmdBuf[cmdLen++] = ch;
    }
  }
}

// ---------------- main
void setup() {
  Serial.begin(115200);
  NRF_CLOCK->EVENTS_HFCLKSTARTED = 0;
  NRF_CLOCK->TASKS_HFCLKSTART = 1;
  while (!NRF_CLOCK->EVENTS_HFCLKSTARTED) {}
  NRF_RADIO->POWER = 1;
  // 1 MHz free-running timestamp; RADIO ADDRESS event captures it into CC[0] through PPI channel 7
  NRF_TIMER2->TASKS_STOP = 1;
  NRF_TIMER2->MODE = TIMER_MODE_MODE_Timer;
  NRF_TIMER2->BITMODE = TIMER_BITMODE_BITMODE_32Bit;
  NRF_TIMER2->PRESCALER = 4;
  NRF_TIMER2->TASKS_CLEAR = 1;
  NRF_TIMER2->TASKS_START = 1;
  NRF_PPI->CH[7].EEP = (uint32_t)&NRF_RADIO->EVENTS_ADDRESS;
  NRF_PPI->CH[7].TEP = (uint32_t)&NRF_TIMER2->TASKS_CAPTURE[0];
  NRF_PPI->CHENSET = 1UL << 7;
  NVIC_SetPriority(RADIO_IRQn, 2);
  NVIC_ClearPendingIRQ(RADIO_IRQn);
  NVIC_EnableIRQ(RADIO_IRQn);
  radioConfig();
  radioStart(cfgLo);
  chStart = lastStat = millis();
}

static void linkLoop() {
  bool any = false;
  while (llTail != llHead) {
    const LlPkt& p = llring[llTail];
    char hx[2 * 48 + 1];
    uint8_t n = p.len > 48 ? 48 : p.len;
    hexTo(hx, p.d + 2, n);
    Serial.printf("LL t=%lu ci=%u r=-%u crc=%u h=%02X len=%u d=%s\n", (unsigned long)p.t, p.ci, p.rssi,
                  p.crcok, p.d[0], p.len, hx);
    llTail = (uint8_t)((llTail + 1) & (LLRING - 1));
    any = true;
  }
  uint32_t now = millis();
  if (linkMode == 2 && now - chStart >= cfgDwell) {
    bleStart((uint8_t)((curCi + 1) % 37));
    chStart = now;
  }
  if (now - lastStat >= 2000) {
    lastStat = now;
    Serial.printf("LLS ci=%u ok=%lu bad=%lu drop=%lu\n", curCi, (unsigned long)llOk, (unsigned long)llBad,
                  (unsigned long)llDrop);
  }
  if (!any) delay(1);
}

void loop() {
  handleSerial();
  if (linkMode) { linkLoop(); return; }

  bool any = false;
  while (rbTail != rbHead) {
    processPacket(ring[rbTail]);
    rbTail = (uint8_t)((rbTail + 1) & (RING_LEN - 1));
    any = true;
  }

  uint32_t now = millis();
  if (cfgFixed < 0) {
    if (now - chStart >= cfgDwell) {
      uint8_t next = curCh + 1;
      if (next > cfgHi || next < cfgLo) { endSweep(); next = cfgLo; }
      radioStart(next);
      chStart = now;
    }
  } else if (now - lastStat >= 2000) {
    lastStat = now;
    endSweep();
    radioStart((uint8_t)cfgFixed);
  }

  if (!any) delay(1);
}
