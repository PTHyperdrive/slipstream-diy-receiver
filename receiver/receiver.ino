// HarpoonRx open receiver: an independent implementation of the 2.4 GHz link a paired Corsair
// Slipstream device expects from its USB receiver (single-device mode), written from the protocol
// notes in docs/PROTOCOL.md. It contains no Corsair code.
//
// What it does
//   * reads the pairing record the original receiver firmware left in flash (0xDD000). It writes that
//     record only when you unpair (or pair, if the private pairing module is present), always in the
//     original layout, so the original firmware can still use it (record_store.h);
//   * runs the link as the master: one 28-byte exchange per 500 us phase, phase 0 on channel A and
//     phase 1 on channel B, beacons that let the device find the link, learn the frame counter and
//     join, 1-bit SN/NESN acknowledgements, AES-CCM payloads (on-chip CCM, 4-byte MIC);
//   * finds the CCM packet-counter offset at runtime from the device's MICs (see FIND below);
//   * presents the device to the PC as a USB HID mouse (16-bit X/Y) and logs everything over USB CDC;
//   * asks the device for its battery level and charging state over bragi (side message type 0x01).
//
// Serial commands (line based, "help" lists them): status, S/V/M [0|1] stats/header/report trace,
// I identity, C <a> <b> channels, K/T <k> <dir> RX/TX counter, F counter search, R restart the link,
// L LEDs on/off, J <dx> <dy> inject movement (test), W <ms> USB report-rate test, X <hex> send a
// side-channel message, G <prop> read a bragi property, unpair, pair (private module only),
// B <addr> <len> dump bootloader code (0xE0000-0xFDFFF only), U explains how to enter DFU.
//
// Board (board.h, HRX_BOARD): PCA10059 dongle or Pro Micro nRF52840 (nice!nano-style).
//   PCA10059: LED2 red = searching, green = connected, yellow = connected with >10% loss, blinking red =
//     not paired, magenta blink = pairing; LED1 flashes on mouse activity; button SW1.
//   Pro Micro: blue LED on = connected (flickers with mouse activity), dips off briefly each second =
//     >10% loss, slow blink = searching, double blink = not paired, 4 Hz = pairing; optional button D9-GND.
// Button: short press = LEDs on/off; hold 3 s (blue / 2 Hz blink), release = restart the link; hold 8 s
// (magenta / 8 Hz blink), release = pair (private module only).
//
// Build: arduino-cli compile --fqbn adafruit:nrf52:pca10056 receiver   (Adafruit nRF52 core 1.7.0)

#include <Arduino.h>
#include <Adafruit_TinyUSB.h>
#include "link_logic.h"
#include "record_store.h"
#include "board.h"

// Over-the-air pairing lives in a separate module that is not published yet (see docs/PROTOCOL.md,
// Pairing); without it the firmware builds and runs an already paired device as before.
#if __has_include("pairing_private.h")
#define HRX_PAIRING 1
#else
#define HRX_PAIRING 0
#endif

#define FW_VERSION "0.4.1"

// ---------------------------------------------------------------- link constants (docs/PROTOCOL.md)
static const uint32_t REC_ADDR[2] = {0x000DD000, 0x000DE000};  // pairing record + its copy
static const uint8_t  PKT_LEN     = 28;     // 3-byte clear header + 21-byte payload + 4-byte MIC
static const uint8_t  PAY_LEN     = 21;
static const uint8_t  HDR_LEN     = 3;
static const uint32_t PHASE_TICKS = 500 * 16;   // TIMER1 at 16 MHz
static const uint32_t RX_TIMEOUT  = 440 * 16;   // give up listening if no address by then
static const uint32_t RX_HARDSTOP = 478 * 16;   // force the radio off before the next phase
static const uint32_t LOSS_FRAMES = 1000;       // ~1 s without a good packet = link lost
static const uint8_t  PPI_TXEN    = 10;         // PPI channel: TIMER1 COMPARE[3] -> RADIO TXEN
static const uint8_t  PPI_ADDRCAP = 11;         // PPI channel: RADIO ADDRESS -> TIMER1 CAPTURE[1]

// ---------------------------------------------------------------- pairing record (from flash)
struct Identity {
  bool     ok;
  bool     haveRecord; // a record in the original layout exists (paired or not); raw holds it
  uint8_t  which;      // 0 = 0xDD000, 1 = the copy at 0xDE000
  uint32_t mode, linkId, devId;
  uint8_t  key[16];
  uint8_t  raw[LL_REC_LEN];
  char     why[64];
};
static Identity id;
static uint32_t bootResetReas, bootGpregret;

static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

static void loadIdentity() {
  memset(&id, 0, sizeof(id));
  for (uint8_t i = 0; i < 2; i++) {
    const uint8_t *r = (const uint8_t *)REC_ADDR[i];
    if (rd32(r) != 1) { snprintf(id.why, sizeof(id.why), "no record at %05lX", (unsigned long)REC_ADDR[i]); continue; }
    id.haveRecord = true;
    memcpy(id.raw, r, LL_REC_LEN);
    id.which  = i;
    id.mode   = rd32(r + 0x08);
    id.linkId = rd32(r + 0x0D);
    id.devId  = rd32(r + 0x11);
    memcpy(id.key, r + 0x1E, 16);
    if (id.mode != 0)          { snprintf(id.why, sizeof(id.why), "mode %lu (only single-device mode 0)", (unsigned long)id.mode); return; }
    if (r[0x0C] != 1)          { strcpy(id.why, "not paired (type 'pair' or hold the button 8 s)"); return; }
    if (r[0x1D] != 1)          { strcpy(id.why, "key not marked valid"); return; }
    if (id.linkId == 0 || id.linkId == 0xFFFFFFFF) { strcpy(id.why, "link ID empty"); return; }
    id.ok = true;
    strcpy(id.why, i == 0 ? "record ok" : "record copy ok");
    return;
  }
}

// The receiver's link ID: the record's (also kept by an unpaired record), else the factory rule of the
// original firmware (FICR.DEVICEID[0] ^ DEVICEID[1]).
static uint32_t receiverLinkId() {
  if (id.haveRecord) {
    const uint32_t v = ll_get32(id.raw + 0x0D);
    if (v != 0 && v != 0xFFFFFFFFu) return v;
  }
  return NRF_FICR->DEVICEID[0] ^ NRF_FICR->DEVICEID[1];
}

static void randomBytes(uint8_t *out, unsigned n) {
  NRF_RNG->CONFIG = RNG_CONFIG_DERCEN_Msk; NRF_RNG->TASKS_START = 1;
  for (unsigned i = 0; i < n; i++) { NRF_RNG->EVENTS_VALRDY = 0; while (!NRF_RNG->EVENTS_VALRDY) {} out[i] = (uint8_t)NRF_RNG->VALUE; }
  NRF_RNG->TASKS_STOP = 1;
}

// What startLink() runs: normally the paired record; the pairing module swaps in its own.
struct LinkCfg { uint32_t linkId, devId; uint8_t key[16]; uint8_t pairing; };
static LinkCfg cfg;
static void cfgFromIdentity() {
  cfg.linkId = id.linkId; cfg.devId = id.devId; memcpy(cfg.key, id.key, 16); cfg.pairing = 0;
}

// ---------------------------------------------------------------- CCM (on-chip, CPU driven)
struct __attribute__((packed, aligned(4))) CcmCnf { uint8_t key[16]; uint8_t ctr[8]; uint8_t dir; uint8_t iv[8]; };
static CcmCnf  ccmCnf;
static uint8_t ccmIn[32] __attribute__((aligned(4)));
static uint8_t ccmOut[32] __attribute__((aligned(4)));
static uint8_t ccmScratch[272] __attribute__((aligned(4)));
static volatile uint32_t ccmCyclesMax;

// One CCM operation. Packet format in memory: [S0][LENGTH][RFU][payload (+MIC)]. S0 is 0 on this
// link and is the only authenticated header byte; the 3-byte link header is not covered.
static bool ccmRun(bool decrypt, uint64_t ctr, uint8_t dir) {
  uint32_t t0 = DWT->CYCCNT;
  for (int i = 0; i < 8; i++) ccmCnf.ctr[i] = (uint8_t)(ctr >> (8 * i));
  ccmCnf.dir = dir;
  NRF_CCM->ENABLE      = CCM_ENABLE_ENABLE_Enabled;
  NRF_CCM->MODE        = (decrypt ? CCM_MODE_MODE_Decryption : CCM_MODE_MODE_Encryption) |
                         (CCM_MODE_DATARATE_2Mbit << CCM_MODE_DATARATE_Pos) |
                         (CCM_MODE_LENGTH_Extended << CCM_MODE_LENGTH_Pos);
  NRF_CCM->CNFPTR      = (uint32_t)&ccmCnf;
  NRF_CCM->INPTR       = (uint32_t)ccmIn;
  NRF_CCM->OUTPTR      = (uint32_t)ccmOut;
  NRF_CCM->SCRATCHPTR  = (uint32_t)ccmScratch;
  NRF_CCM->MAXPACKETSIZE = 0x1B;    // keystream for 27 bytes, not the default 251
  NRF_CCM->SHORTS      = CCM_SHORTS_ENDKSGEN_CRYPT_Msk;
  NRF_CCM->EVENTS_ENDKSGEN = 0;
  NRF_CCM->EVENTS_ENDCRYPT = 0;
  NRF_CCM->EVENTS_ERROR    = 0;
  NRF_CCM->TASKS_KSGEN = 1;
  uint32_t guard = 0;
  while (!NRF_CCM->EVENTS_ENDCRYPT && !NRF_CCM->EVENTS_ERROR && ++guard < 20000) {}
  bool ok = NRF_CCM->EVENTS_ENDCRYPT && (!decrypt || NRF_CCM->MICSTATUS);
  uint32_t dt = DWT->CYCCNT - t0;
  if (dt > ccmCyclesMax) ccmCyclesMax = dt;
  return ok;
}

// ---------------------------------------------------------------- link state (ISR owned)
enum RadioStep : uint8_t { RS_IDLE, RS_TXRAMP, RS_TX, RS_RXRAMP, RS_RX };
static volatile RadioStep rs = RS_IDLE;

static uint8_t txBuf[2][PKT_LEN] __attribute__((aligned(4)));   // one per phase
static uint8_t rxBuf[PKT_LEN] __attribute__((aligned(4)));
static uint8_t plainTx[PAY_LEN];                                 // receiver payload: all zero

static uint64_t N;          // frame counter (36 bits used)
static uint8_t  ph;         // phase of the exchange in progress
static uint32_t crcInit;
static LinkLogic LL;        // beacon schedule, slot state and ACK bits (link_logic.h)
static uint64_t lastGoodFrame;

static volatile bool gotAddr, gotEnd, crcOk;
static volatile uint8_t rssi;
static volatile uint32_t rxAddrTick, rxEndTick;   // TIMER1 ticks into the phase (ADDRESS by PPI capture)

// counter offset search. Our TX and RX in one exchange share a counter; the device's RX/TX match.
struct Cand { int8_t k; uint8_t dir; };
static const Cand CANDS[] = {{-1, 1}, {0, 1}, {-2, 1}, {1, 1}, {-3, 1}, {2, 1},
                             {-1, 0}, {0, 0}, {-2, 0}, {1, 0}, {-3, 0}, {2, 0}};
static const uint8_t NCANDS = sizeof(CANDS) / sizeof(CANDS[0]);
static int8_t   ctrK = -1;
static volatile int8_t  txK = -1;      // our TX counter offset (not yet confirmed by the device)
static volatile uint8_t txDir = 0;
static uint8_t  rxDir = 1;
static bool     ctrLocked;
static uint8_t  candIdx;
static uint16_t micFailRun;
static volatile bool forceSearch;
static volatile bool keyChanging;      // pairing: the device's payloads may still use its old key

// stats (read by loop)
struct Stats {
  uint32_t ex, rxAddr, rxOk, rxBad, miss, micOk, micBad, dup, newData, reports, joins, lost, tries;
  uint32_t devHeard, devData;
  uint32_t types[16];
  uint32_t armTicksMax, overruns;            // when the next TX was armed; armed after the phase edge
  uint32_t addrMin, addrMax, endMax;         // device packet: address and end, ticks into the phase
  uint32_t rssiSum, rssiCnt;                 // RSSISAMPLE (-dBm) of good packets
  uint32_t moves;                            // reports with movement or a button change
  uint32_t sideTx, sideAcks, sideRx;         // side-channel bytes out, payloads acknowledged, bytes in
};
static volatile Stats st;

// events to the log (single producer: ISR, single consumer: loop)
struct Ev { uint8_t kind, a, b, c; uint32_t n; uint8_t d[24]; };
enum { EV_JOIN = 1, EV_LOST, EV_LOCK, EV_UNLOCK, EV_HDR, EV_REP, EV_OTHER, EV_IDHDR };
static Ev evq[64];
static volatile uint8_t evHead, evTail;
static volatile bool traceHdr, traceRep, traceStats = true;
static volatile uint32_t hdrBudget, repBudget;

static void pushEv(uint8_t kind, uint8_t a, uint8_t b, uint8_t c, const uint8_t *d, uint8_t dl) {
  uint8_t h = evHead, nh = (uint8_t)((h + 1) & 63);
  if (nh == evTail) return;   // full: drop
  Ev &e = evq[h];
  e.kind = kind; e.a = a; e.b = b; e.c = c; e.n = (uint32_t)N;
  memset(e.d, 0, sizeof(e.d));
  if (d && dl) memcpy(e.d, d, dl > sizeof(e.d) ? sizeof(e.d) : dl);
  evHead = nh;
}

// mouse output (ISR accumulates, loop sends)
static volatile int32_t accX, accY, accW, accP;
static volatile uint16_t buttons;
static volatile bool mouseDirty;
static volatile uint32_t movesTotal;   // reports with movement or a button change since boot (LED1)

// side channel (framing in link_logic.h). loop() frames messages into the ring; the radio ISR cuts it
// into <= 20-byte chunks, one per payload, each held until the device acknowledges it.
static uint8_t  sideRing[512];
static volatile uint16_t sideHead, sideTail;          // head: loop, tail: ISR
static uint8_t  chunk[PAY_LEN - 1], chunkLen, chunkSeq;
static bool     chunkLoaded;
static uint8_t  payloadSeq[2];                        // chunk carried by txBuf[phase] (0 = none)
static uint32_t seenAcks;
static LLDeframer rxDef;
struct Msg { uint8_t len; uint8_t d[LL_FRAME_MAX]; };
static Msg msgq[8];
static volatile uint8_t msgHead, msgTail;

static void sideReset() { sideTail = sideHead; chunkLoaded = false; payloadSeq[0] = payloadSeq[1] = 0; rxDef.len = 0; }

static inline uint64_t ctrFor(uint64_t n, uint8_t p) { return (uint64_t)((int64_t)(2 * n + p) + ctrK); }

static void encryptPayloadFor(uint8_t *buf, uint64_t n, uint8_t p) {
  // the payload carries the current chunk until it is acknowledged (the header's data bit says whether
  // this copy counts); a new chunk is cut only after the previous one was acknowledged
  if (!chunkLoaded && sideTail != sideHead && LL.slotState == 4) {
    chunkLen = 0;
    uint16_t t = sideTail;
    while (chunkLen < sizeof(chunk) && t != sideHead) { chunk[chunkLen++] = sideRing[t]; t = (t + 1) & 511; }
    sideTail = t;
    chunkLoaded = true;
    chunkSeq = (uint8_t)(chunkSeq % 255 + 1);
    st.sideTx += chunkLen;
  }
  memset(plainTx, 0, sizeof(plainTx));
  if (chunkLoaded) { plainTx[0] = (uint8_t)(chunkLen << 1); memcpy(plainTx + 1, chunk, chunkLen); }
  payloadSeq[p] = chunkLoaded ? chunkSeq : 0;
  ccmIn[0] = 0; ccmIn[1] = PAY_LEN; ccmIn[2] = 0;
  memcpy(ccmIn + 3, plainTx, PAY_LEN);
  ccmRun(false, (uint64_t)((int64_t)(2 * n + p) + txK), txDir);
  memcpy(buf + HDR_LEN, ccmOut + 3, PAY_LEN + 4);
}

// ---------------------------------------------------------------- receive processing
static void deliver(const uint8_t *pl) {
  LLReport r;
  const uint8_t type = ll_parse(pl, &r);
  if (type == 1 || type == 3 || type == 4) {
    if (r.dx || r.dy || r.wheel || r.pan || r.buttons != buttons) { st.moves++; movesTotal++; }
    buttons = r.buttons;
    accX += r.dx; accY += r.dy; accW += r.wheel; accP += r.pan;
    if (r.dx || r.dy || r.wheel || r.pan) mouseDirty = true;
  }
  // side data follows the report (or byte 0 when there is none)
  if (r.sideLen) {
    const uint8_t off = (pl[0] & 1) ? (uint8_t)(2 + LL_REPORT_LEN[pl[1] & 7]) : 1;
    for (uint8_t i = 0; i < r.sideLen && off + i < PAY_LEN; i++) {
      const int m = ll_deframe(&rxDef, pl[off + i]);
      if (m >= 0) {
        const uint8_t h = msgHead, nh = (uint8_t)((h + 1) & 7);
        if (nh != msgTail) { msgq[h].len = (uint8_t)m; memcpy(msgq[h].d, rxDef.buf, m); msgHead = nh; }
      }
    }
    st.sideRx += r.sideLen;
  }
  if (type) {
    st.reports++;
    // The mouse sends a report in every exchange (2000/s), mostly all zero: trace only the ones that change
    // something (buttons, wheel, tilt) or move, so the 16-a-second budget is not spent on idle reports.
    // Only buttons, dX, dY, wheel and tilt are compared (bytes 0-7 of the report); the timestamp is not.
    static uint8_t lastRep[8];
    const uint8_t n = LL_REPORT_LEN[type & 7] < 8 ? LL_REPORT_LEN[type & 7] : 8;
    bool moving = false;
    for (uint8_t i = 2; i < n; i++) moving |= pl[2 + i] != 0;          // dX, dY, wheel, tilt
    const bool changed = memcmp(lastRep, pl + 2, n) != 0;
    memcpy(lastRep, pl + 2, n);
    if (traceRep && repBudget && (changed || moving)) { repBudget--; pushEv(EV_REP, type, LL_REPORT_LEN[type & 7], pl[0], pl, PAY_LEN); }
  } else if (r.sideLen) {
    if (traceRep && repBudget) { repBudget--; pushEv(EV_OTHER, 0, r.sideLen, pl[0], pl, PAY_LEN); }
  }
}

// Clear header of a good device packet: counters, join, ACK bits. No crypto, so it is quick and the
// next TX can be armed right after it. Returns ll_on_rx's result (1 new data, -1 duplicate, 0 none).
static int processRxHeader() {
  const uint8_t h0 = rxBuf[0], h1 = rxBuf[1], h2 = rxBuf[2];
  const uint8_t type = h0 & 0xF0;
  st.rxOk++;
  st.types[type >> 4]++;
  if (h0 & 1) st.devHeard++;
  if (h0 & 2) st.devData++;
  lastGoodFrame = N;
  if (traceHdr && hdrBudget) { hdrBudget--; pushEv(EV_HDR, h0, h1, h2, nullptr, 0); }

  int joined;
  const int nd = ll_on_rx(&LL, h0, h1, h2, &joined);
  if (nd > 0) st.newData++;
  if (nd < 0) st.dup++;
  if (joined) { st.joins++; pushEv(EV_JOIN, h0, h1, h2, nullptr, 0); }
  return nd;
}

// Payload of the same packet (exchange n, p): decrypt with the locked counter, or try the next
// candidate while searching. Runs after the next TX is armed; it ends during that TX's ramp-up.
static void processRxPayload(uint64_t n, uint8_t p, bool newData) {
  ccmIn[0] = 0; ccmIn[1] = PAY_LEN + 4; ccmIn[2] = 0;
  memcpy(ccmIn + 3, rxBuf + HDR_LEN, PAY_LEN + 4);
  if (ctrLocked) {
    if (ccmRun(true, (uint64_t)((int64_t)(2 * n + p) + ctrK), rxDir)) {
      st.micOk++; micFailRun = 0;
      if (newData) deliver(ccmOut + 3);
    } else {
      st.micBad++;
      if (!keyChanging && ++micFailRun >= 400) { ctrLocked = false; micFailRun = 0; pushEv(EV_UNLOCK, 0, 0, 0, nullptr, 0); }
    }
  } else {
    const Cand c = CANDS[candIdx];
    st.tries++;
    if (ccmRun(true, (uint64_t)((int64_t)(2 * n + p) + c.k), c.dir)) {
      ctrK = c.k; rxDir = c.dir; ctrLocked = true; micFailRun = 0;
      st.micOk++;
      pushEv(EV_LOCK, (uint8_t)c.k, c.dir, candIdx, nullptr, 0);
      if (newData) deliver(ccmOut + 3);
    } else {
      st.micBad++;
      candIdx = (uint8_t)((candIdx + 1) % NCANDS);
    }
  }
}

static void processMiss() {
  st.miss++;
  ll_on_miss(&LL);
  if (LL.slotState == 4 && (N - lastGoodFrame) > LOSS_FRAMES) {
    ll_lost(&LL);
    st.lost++;
    pushEv(EV_LOST, 0, 0, 0, nullptr, 0);
  }
}

// End of one exchange. Order matters: the device's packet ends about 430 us into the 500 us phase and a
// CCM pass takes ~130 us, so the next TX (channel, buffer, header) is armed first, from the clear header
// alone, and the payload is decrypted afterwards while that TX ramps up.
static void endExchange() {
  NRF_TIMER1->TASKS_CAPTURE[1] = 1;
  const uint32_t t0 = NRF_TIMER1->CC[1];
  const bool good = gotAddr && gotEnd && crcOk;
  int nd = 0;
  if (good) nd = processRxHeader();
  else { if (gotAddr && gotEnd) st.rxBad++; processMiss(); }
  if (forceSearch) { forceSearch = false; ctrLocked = false; candIdx = 0; }
  if (LL.txAcks != seenAcks) { seenAcks = LL.txAcks; chunkLoaded = false; st.sideAcks++; }
  if (LL.slotState != 4 && (chunkLoaded || sideTail != sideHead)) sideReset();

  const uint64_t rxN = N;
  const uint8_t  rxPh = ph;
  st.ex++;
  ph ^= 1;
  if (ph == 0) N++;

  LL.dataPending = chunkLoaded && payloadSeq[ph] == chunkSeq;
  ll_build_header(&LL, txBuf[ph], N, ph);            // payload was encrypted when the previous TX finished
  NRF_RADIO->FREQUENCY = ph ? LL.chB : LL.chA;
  NRF_RADIO->PACKETPTR = (uint32_t)txBuf[ph];
  NRF_RADIO->SHORTS    = RADIO_SHORTS_READY_START_Msk | RADIO_SHORTS_END_DISABLE_Msk |
                         RADIO_SHORTS_DISABLED_RXEN_Msk | RADIO_SHORTS_ADDRESS_RSSISTART_Msk;
  gotAddr = gotEnd = crcOk = false;
  rs = RS_TXRAMP;

  NRF_TIMER1->TASKS_CAPTURE[1] = 1;                  // armed at: must be before the phase edge (TXEN)
  const uint32_t t1 = NRF_TIMER1->CC[1];
  if (t1 < t0) st.overruns++;                        // the timer wrapped: TXEN fired before we armed
  else if (t1 > st.armTicksMax) st.armTicksMax = t1;

  if (good) processRxPayload(rxN, rxPh, nd > 0);
}

extern "C" void RADIO_IRQHandler(void) {
  if (NRF_RADIO->EVENTS_READY) {
    NRF_RADIO->EVENTS_READY = 0;
    if (rs == RS_TXRAMP) rs = RS_TX;
    else if (rs == RS_RXRAMP) rs = RS_RX;
  }
  if (NRF_RADIO->EVENTS_ADDRESS) {
    NRF_RADIO->EVENTS_ADDRESS = 0;
    if (rs == RS_TX) NRF_RADIO->PACKETPTR = (uint32_t)rxBuf;   // read again at the RX START
    else if (rs == RS_RX) { gotAddr = true; st.rxAddr++; }
  }
  if (NRF_RADIO->EVENTS_END) {
    NRF_RADIO->EVENTS_END = 0;
    if (rs == RS_RX) {
      gotEnd = true; crcOk = NRF_RADIO->CRCSTATUS; rssi = (uint8_t)NRF_RADIO->RSSISAMPLE;
      rxAddrTick = NRF_TIMER1->CC[1];              // captured by PPI at this packet's ADDRESS
      NRF_TIMER1->TASKS_CAPTURE[1] = 1;
      rxEndTick = NRF_TIMER1->CC[1];
      if (crcOk) {
        st.rssiSum += rssi; st.rssiCnt++;
        if (st.addrMin == 0 || rxAddrTick < st.addrMin) st.addrMin = rxAddrTick;
        if (rxAddrTick > st.addrMax) st.addrMax = rxAddrTick;
        if (rxEndTick > st.endMax) st.endMax = rxEndTick;
      }
    }
  }
  if (NRF_RADIO->EVENTS_DISABLED) {
    NRF_RADIO->EVENTS_DISABLED = 0;
    if (rs == RS_TX) {
      // the DISABLED->RXEN short has already fired: drop it so the RX does not restart itself
      NRF_RADIO->SHORTS = RADIO_SHORTS_READY_START_Msk | RADIO_SHORTS_END_DISABLE_Msk |
                          RADIO_SHORTS_ADDRESS_RSSISTART_Msk;
      rs = RS_RXRAMP;
      // encrypt the payload of the next exchange now, while the radio only listens
      uint8_t np = ph ^ 1;
      uint64_t nn = np == 0 ? N + 1 : N;
      encryptPayloadFor(txBuf[np], nn, np);
    } else if (rs == RS_RX || rs == RS_RXRAMP) {
      endExchange();
    }
  }
}

extern "C" void TIMER1_IRQHandler(void) {
  if (NRF_TIMER1->EVENTS_COMPARE[2]) {         // 440 us: nobody answered
    NRF_TIMER1->EVENTS_COMPARE[2] = 0;
    if ((rs == RS_RX || rs == RS_RXRAMP) && !gotAddr) NRF_RADIO->TASKS_DISABLE = 1;
  }
  if (NRF_TIMER1->EVENTS_COMPARE[0]) {         // 478 us: whatever happens, free the radio
    NRF_TIMER1->EVENTS_COMPARE[0] = 0;
    if (rs == RS_RX || rs == RS_RXRAMP) NRF_RADIO->TASKS_DISABLE = 1;
  }
}

// ---------------------------------------------------------------- bring-up
static bool linkRunning;
#if HRX_PAIRING
static void pairing_on_link_start();   // pairing_private.h: installs its header hooks
#endif

static void startLink() {
  NRF_CLOCK->EVENTS_HFCLKSTARTED = 0;
  NRF_CLOCK->TASKS_HFCLKSTART = 1;
  while (!NRF_CLOCK->EVENTS_HFCLKSTARTED) {}

  // random starting frame counter (the original also starts at random)
  NRF_RNG->CONFIG = 1; NRF_RNG->TASKS_START = 1;
  uint32_t r = 0;
  for (int i = 0; i < 4; i++) { NRF_RNG->EVENTS_VALRDY = 0; while (!NRF_RNG->EVENTS_VALRDY) {} r = (r << 8) | NRF_RNG->VALUE; }
  NRF_RNG->TASKS_STOP = 1;
  N = r & 0x0FFFFFFF; ph = 0;

  ll_init(&LL, cfg.linkId, cfg.devId, 50, 76);
  LL.pairing = cfg.pairing;
#if HRX_PAIRING
  pairing_on_link_start();
#endif
  seenAcks = 0;
  sideReset();
  memcpy(ccmCnf.key, cfg.key, 16);
  memset(ccmCnf.iv, 0, 8);

  crcInit = (cfg.linkId ^ (cfg.linkId >> 8)) & 0xFFFFFF;
  if (crcInit == 0) crcInit = 1;

  NRF_RADIO->POWER = 0; NRF_RADIO->POWER = 1;
  NRF_RADIO->MODE        = RADIO_MODE_MODE_Ble_2Mbit;
  NRF_RADIO->MODECNF0    = (RADIO_MODECNF0_RU_Fast << RADIO_MODECNF0_RU_Pos) |
                           (RADIO_MODECNF0_DTX_Center << RADIO_MODECNF0_DTX_Pos);
  NRF_RADIO->TXPOWER     = RADIO_TXPOWER_TXPOWER_Pos4dBm;
  NRF_RADIO->PCNF0       = 0;
  NRF_RADIO->PCNF1       = (0xFEUL << RADIO_PCNF1_MAXLEN_Pos) | ((uint32_t)PKT_LEN << RADIO_PCNF1_STATLEN_Pos) |
                           (1UL << RADIO_PCNF1_BALEN_Pos) | (RADIO_PCNF1_ENDIAN_Big << RADIO_PCNF1_ENDIAN_Pos) |
                           (RADIO_PCNF1_WHITEEN_Enabled << RADIO_PCNF1_WHITEEN_Pos);
  NRF_RADIO->BASE0       = 0x1D000000;          // receiver -> device
  NRF_RADIO->BASE1       = 0xE2000000;          // device -> receiver
  NRF_RADIO->PREFIX0     = (0x97UL << 8) | 0x68;
  NRF_RADIO->TXADDRESS   = 0;
  NRF_RADIO->RXADDRESSES = 1UL << 1;
  NRF_RADIO->CRCCNF      = (RADIO_CRCCNF_LEN_Three << RADIO_CRCCNF_LEN_Pos) |
                           (RADIO_CRCCNF_SKIPADDR_Skip << RADIO_CRCCNF_SKIPADDR_Pos);
  NRF_RADIO->CRCPOLY     = 0x65B;
  NRF_RADIO->CRCINIT     = crcInit;
  NRF_RADIO->DATAWHITEIV = 0x40;                // never changed by the original: reset value
  NRF_RADIO->EVENTS_READY = NRF_RADIO->EVENTS_ADDRESS = NRF_RADIO->EVENTS_END = NRF_RADIO->EVENTS_DISABLED = 0;
  NRF_RADIO->INTENSET    = RADIO_INTENSET_READY_Msk | RADIO_INTENSET_ADDRESS_Msk |
                           RADIO_INTENSET_END_Msk | RADIO_INTENSET_DISABLED_Msk;

  // first exchange: encrypt + header, then let the timer start it
  encryptPayloadFor(txBuf[0], N, 0);
  ll_build_header(&LL, txBuf[0], N, 0);
  NRF_RADIO->FREQUENCY = LL.chA;
  NRF_RADIO->PACKETPTR = (uint32_t)txBuf[0];
  NRF_RADIO->SHORTS    = RADIO_SHORTS_READY_START_Msk | RADIO_SHORTS_END_DISABLE_Msk |
                         RADIO_SHORTS_DISABLED_RXEN_Msk | RADIO_SHORTS_ADDRESS_RSSISTART_Msk;
  rs = RS_TXRAMP;

  NRF_TIMER1->TASKS_STOP = 1;
  NRF_TIMER1->MODE      = TIMER_MODE_MODE_Timer;
  NRF_TIMER1->BITMODE   = TIMER_BITMODE_BITMODE_32Bit;
  NRF_TIMER1->PRESCALER = 0;
  NRF_TIMER1->CC[3]     = PHASE_TICKS;
  NRF_TIMER1->CC[2]     = RX_TIMEOUT;
  NRF_TIMER1->CC[0]     = RX_HARDSTOP;
  NRF_TIMER1->SHORTS    = TIMER_SHORTS_COMPARE3_CLEAR_Msk;
  NRF_TIMER1->EVENTS_COMPARE[0] = NRF_TIMER1->EVENTS_COMPARE[2] = NRF_TIMER1->EVENTS_COMPARE[3] = 0;
  NRF_TIMER1->INTENSET  = TIMER_INTENSET_COMPARE0_Msk | TIMER_INTENSET_COMPARE2_Msk;

  NRF_PPI->CH[PPI_TXEN].EEP = (uint32_t)&NRF_TIMER1->EVENTS_COMPARE[3];
  NRF_PPI->CH[PPI_TXEN].TEP = (uint32_t)&NRF_RADIO->TASKS_TXEN;
  NRF_PPI->CH[PPI_ADDRCAP].EEP = (uint32_t)&NRF_RADIO->EVENTS_ADDRESS;
  NRF_PPI->CH[PPI_ADDRCAP].TEP = (uint32_t)&NRF_TIMER1->TASKS_CAPTURE[1];
  NRF_PPI->CHENSET = (1UL << PPI_TXEN) | (1UL << PPI_ADDRCAP);

  NVIC_SetPriority(RADIO_IRQn, 0);  NVIC_ClearPendingIRQ(RADIO_IRQn);  NVIC_EnableIRQ(RADIO_IRQn);
  NVIC_SetPriority(TIMER1_IRQn, 0); NVIC_ClearPendingIRQ(TIMER1_IRQn); NVIC_EnableIRQ(TIMER1_IRQn);

  NRF_TIMER1->TASKS_CLEAR = 1;
  NRF_TIMER1->TASKS_START = 1;
  linkRunning = true;
}

static void stopLink() {
  NVIC_DisableIRQ(TIMER1_IRQn);
  NVIC_DisableIRQ(RADIO_IRQn);
  NRF_PPI->CHENCLR = (1UL << PPI_TXEN) | (1UL << PPI_ADDRCAP);
  NRF_TIMER1->TASKS_STOP = 1;
  NRF_TIMER1->INTENCLR = 0xFFFFFFFF;
  NRF_RADIO->INTENCLR = 0xFFFFFFFF;
  NRF_RADIO->SHORTS = 0;
  NRF_RADIO->EVENTS_DISABLED = 0;
  NRF_RADIO->TASKS_DISABLE = 1;
  for (uint32_t i = 0; i < 100000 && !NRF_RADIO->EVENTS_DISABLED; i++) {}
  NRF_CCM->ENABLE = 0;
  linkRunning = false;
}

// ---------------------------------------------------------------- USB HID mouse
static const uint8_t hidDesc[] = {
  0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00,
  0x05, 0x09, 0x19, 0x01, 0x29, 0x08, 0x15, 0x00, 0x25, 0x01, 0x95, 0x08, 0x75, 0x01, 0x81, 0x02,  // 8 buttons
  0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x16, 0x01, 0x80, 0x26, 0xFF, 0x7F, 0x75, 0x10, 0x95, 0x02,
  0x81, 0x06,                                                                                       // X, Y: 16 bit
  0x09, 0x38, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06,                           // wheel
  0x05, 0x0C, 0x0A, 0x38, 0x02, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06,         // AC pan
  0xC0, 0xC0};
struct __attribute__((packed)) MouseReport { uint8_t buttons; int16_t x, y; int8_t wheel, pan; };
static Adafruit_USBD_HID usbHid(hidDesc, sizeof(hidDesc), HID_ITF_PROTOCOL_NONE, 1, false);   // 1 ms interval
static uint8_t lastButtons;
static uint32_t usbSent, usbSentLast;          // reports handed to USB: this second, the previous one
static uint32_t usbTotal;                      // reports handed to USB since boot
static uint32_t wiggleUntil, wiggleMs, wiggleTotal0;   // W test: keep a report pending every pass until then
static bool     wiggleReport;
static int8_t   wiggleDir = 1;

static int32_t takeClamped(volatile int32_t &acc, int32_t lim) {
  int32_t v = acc;
  if (v > lim) v = lim;
  if (v < -lim) v = -lim;
  acc -= v;
  return v;
}

static void pumpMouse() {
  if (!usbHid.ready()) return;
  if ((int32_t)(wiggleUntil - millis()) > 0) {         // W test: 1 count right/left alternately
    __disable_irq(); accX += wiggleDir; mouseDirty = true; __enable_irq();
    wiggleDir = (int8_t)-wiggleDir;
  }
  MouseReport m;
  __disable_irq();
  if (!mouseDirty && buttons == lastButtons) { __enable_irq(); return; }
  m.buttons = (uint8_t)buttons;
  m.x = (int16_t)takeClamped(accX, 32767);
  m.y = (int16_t)takeClamped(accY, 32767);
  m.wheel = (int8_t)takeClamped(accW, 127);
  m.pan = (int8_t)takeClamped(accP, 127);
  mouseDirty = accX || accY || accW || accP;
  __enable_irq();
  lastButtons = m.buttons;
  if (usbHid.sendReport(0, &m, sizeof(m))) { usbSent++; usbTotal++; }
}

// LEDs and button: see board.h (PCA10059 or Pro Micro nRF52840).

// ---------------------------------------------------------------- per-second snapshot (status, LED, log)
static Stats last;                 // the previous second
static uint32_t lastCcm;
static uint32_t totJoins, totLost, connSince, bootMs;
static bool wasConnected;
static const char *ledName = "off";
static bool ledsOn = true;

static void snapshot() {
  __disable_irq();
  memcpy(&last, (const void *)&st, sizeof(last));
  memset((void *)&st, 0, sizeof(st));
  lastCcm = ccmCyclesMax; ccmCyclesMax = 0;
  hdrBudget = 16; repBudget = 16;
  __enable_irq();
  usbSentLast = usbSent; usbSent = 0;
  totJoins += last.joins; totLost += last.lost;
}

// good packets per 1000 exchanges in the previous second
static uint32_t goodPermille() { return last.ex ? (uint32_t)((uint64_t)last.rxOk * 1000 / last.ex) : 0; }

// ---------------------------------------------------------------- log + console
static const char *stateName(uint8_t s) { return s == 4 ? "connected" : "listening"; }

static void printIdentity() {
  Serial.printf("ID %s: %s; mode=%lu linkID=..%02X devID=..%02X key=%s | boot resetreas=%08lX gpregret=%02lX\n", id.ok ? "OK" : "FAIL", id.why,
                (unsigned long)id.mode, (unsigned)(id.linkId >> 24), (unsigned)(id.devId >> 24),
                id.ok ? "present (not shown)" : "-", (unsigned long)bootResetReas, (unsigned long)bootGpregret);
}

static void hex(const uint8_t *d, uint8_t n, char *out) {
  static const char *H = "0123456789ABCDEF";
  for (uint8_t i = 0; i < n; i++) { out[2 * i] = H[d[i] >> 4]; out[2 * i + 1] = H[d[i] & 15]; }
  out[2 * n] = 0;
}

static void drainEvents() {
  char hx[64];
  while (evTail != evHead) {
    Ev e = evq[evTail];
    evTail = (uint8_t)((evTail + 1) & 63);
    switch (e.kind) {
      case EV_JOIN:   Serial.printf("JOIN N=%08lX device joined (hdr %02X %02X %02X)\n", (unsigned long)e.n, e.a, e.b, e.c); break;
      case EV_LOST:   Serial.printf("LOST N=%08lX no good packet for %lu frames\n", (unsigned long)e.n, (unsigned long)LOSS_FRAMES); break;
      case EV_LOCK:   Serial.printf("LOCK N=%08lX counter = 2N+phase%+d, device->receiver dir=%u (candidate %u)\n",
                                    (unsigned long)e.n, (int8_t)e.a, e.b, e.c); break;
      case EV_UNLOCK: Serial.printf("UNLOCK N=%08lX MIC failures, searching the counter again\n", (unsigned long)e.n); break;
      case EV_HDR:    Serial.printf("HDR N=%08lX type=%X flags=%X %02X %02X\n", (unsigned long)e.n, e.a >> 4, e.a & 15, e.b, e.c); break;
      case EV_REP:    hex(e.d, PAY_LEN, hx); Serial.printf("REP N=%08lX type=%u len=%u %s\n", (unsigned long)e.n, e.a, e.b, hx); break;
      case EV_OTHER:  hex(e.d, PAY_LEN, hx); Serial.printf("SIDE N=%08lX len=%u %s\n", (unsigned long)e.n, e.b, hx); break;
    }
  }
}

static void printStats() {
  const Stats &s = last;
  const uint32_t ccm = lastCcm;
  char types[80]; int o = 0;
  for (int i = 0; i < 16; i++) if (s.types[i]) o += snprintf(types + o, sizeof(types) - o, " %X:%lu", i, (unsigned long)s.types[i]);
  types[o] = 0;
  // Print::printf formats into 256 bytes, so the line goes out in pieces
  Serial.printf("ST N=%08lX %s ch=%u/%u ctr=%s%+d dir=%u | ex=%lu addr=%lu ok=%lu crcbad=%lu miss=%lu mic=%lu/%lu",
                (unsigned long)N, stateName(LL.slotState), LL.chA, LL.chB, ctrLocked ? "locked " : "search ", ctrK, rxDir,
                (unsigned long)s.ex, (unsigned long)s.rxAddr, (unsigned long)s.rxOk, (unsigned long)s.rxBad,
                (unsigned long)s.miss, (unsigned long)s.micOk, (unsigned long)s.micBad);
  Serial.printf(" tries=%lu new=%lu dup=%lu rep=%lu joins=%lu lost=%lu | dev heard=%lu data=%lu | tx=%+d/%u",
                (unsigned long)s.tries, (unsigned long)s.newData, (unsigned long)s.dup, (unsigned long)s.reports,
                (unsigned long)s.joins, (unsigned long)s.lost, (unsigned long)s.devHeard, (unsigned long)s.devData,
                txK, txDir);
  Serial.printf(" | side tx=%lu acks=%lu rx=%lu frames=%lu/%lu", (unsigned long)s.sideTx, (unsigned long)s.sideAcks,
                (unsigned long)s.sideRx, (unsigned long)rxDef.good, (unsigned long)rxDef.bad);
  Serial.printf(" arm=%luus over=%lu devaddr=%lu-%luus devend=%luus ccm=%luus | types%s\n",
                (unsigned long)(s.armTicksMax / 16), (unsigned long)s.overruns, (unsigned long)(s.addrMin / 16),
                (unsigned long)(s.addrMax / 16), (unsigned long)(s.endMax / 16), (unsigned long)(ccm / 64), types);
}

static void hms(uint32_t ms, char *out) {
  uint32_t t = ms / 1000;
  sprintf(out, "%02lu:%02lu:%02lu", (unsigned long)(t / 3600), (unsigned long)(t / 60 % 60), (unsigned long)(t % 60));
}

// ---------------------------------------------------------------- bragi requests (one in flight at a time)
// The device answers each request with one message and its send queue is small, so requests never overlap.
enum { BR_NONE, BR_BATTERY, BR_USER, BR_PAIRING };
static uint8_t  brOwner, brCmd, brProp;
static uint32_t brSentMs;
static int16_t  battPermille = -1;     // tenths of a percent, -1 unknown
static uint8_t  battCharge;            // 1 charging, 2 discharging, 3 full, 0 unknown
static uint32_t battNextMs;
static bool     battChargeNext;
static bool sideSend(const uint8_t *msg, unsigned len);
#if HRX_PAIRING
static void pairing_on_bragi(uint8_t cmd, int status, uint32_t value);
static void pairing_on_message(const uint8_t *m, unsigned len);
static bool pairing_active();
static void pairing_start(bool askDevice);
static void pairing_tick(uint32_t now);
static bool pairing_undo();
#endif

static const char *chargeName(uint8_t c) { return c == 1 ? "charging" : c == 2 ? "discharging" : c == 3 ? "full" : "?"; }

// pkt: a bragi packet (0x08, command, arguments), at most 64 bytes
static bool bragiRequest(uint8_t owner, const uint8_t *pkt, unsigned len) {
  if (brOwner != BR_NONE || len < 2 || len > 64) return false;
  uint8_t msg[65];
  msg[0] = LL_MSG_BRAGI_REQ;
  memcpy(msg + 1, pkt, len);
  if (!sideSend(msg, len + 1)) return false;
  brOwner = owner; brCmd = (uint8_t)(pkt[1] & 0x7F); brProp = len > 2 ? pkt[2] : 0; brSentMs = millis();
  return true;
}
static bool bragiGet(uint8_t owner, uint8_t prop) {
  uint8_t msg[4];
  ll_bragi_get(prop, msg);
  return bragiRequest(owner, msg + 1, 3);
}

static void onBragiReply(uint8_t cmd, int status, uint32_t value) {
  const uint8_t owner = brOwner, prop = brProp;
  if (owner == BR_NONE || cmd != brCmd) {
    if (Serial) Serial.printf("BRAGI unexpected reply cmd=%02X status=%d\n", cmd, status);
    return;
  }
  brOwner = BR_NONE;
  if (owner == BR_BATTERY || owner == BR_USER) {
    if (cmd == LL_BRAGI_GET && status == 0) {
      if (prop == LL_PROP_BATTERY && value <= 1000) battPermille = (int16_t)value;
      if (prop == LL_PROP_CHARGE && value <= 3) battCharge = (uint8_t)value;
    }
    if (owner == BR_BATTERY && prop == LL_PROP_BATTERY) battChargeNext = true;
    if (owner == BR_USER && Serial) Serial.printf("BRAGI get %02X -> status=%d value=%lu (0x%lX)\n", prop, status,
                                                  (unsigned long)value, (unsigned long)value);
  }
#if HRX_PAIRING
  else if (owner == BR_PAIRING) pairing_on_bragi(cmd, status, value);
#endif
}

// Battery level, then charging state: 2 s after the device connects and every 60 s after that.
static void pollBattery(uint32_t now, bool connected) {
#if HRX_PAIRING
  if (pairing_active()) return;                    // the device may not share our key yet
#endif
  if (!connected) { brOwner = BR_NONE; battNextMs = now + 2000; battChargeNext = false; return; }
  if (brOwner != BR_NONE) { if (now - brSentMs > 2000) brOwner = BR_NONE; return; }   // unanswered: drop it
  if (battChargeNext) { battChargeNext = false; bragiGet(BR_BATTERY, LL_PROP_CHARGE); return; }
  if ((int32_t)(now - battNextMs) >= 0 && bragiGet(BR_BATTERY, LL_PROP_BATTERY)) battNextMs = now + 60000;
}

// One line a person can read: is the mouse connected, how well, and what the dongle is doing.
static void printStatus() {
  char up[16], conn[16];
  const uint32_t now = millis();
  hms(now - bootMs, up);
  const bool c = linkRunning && LL.slotState == 4;
  hms(c ? now - connSince : 0, conn);
  const uint32_t pm = goodPermille();
  const int rssi = last.rssiCnt ? -(int)(last.rssiSum / last.rssiCnt) : 0;
  if (!id.ok) Serial.printf("STATUS link=off (%s)", id.why);
  else Serial.printf("STATUS link=%s for=%s", c ? "connected" : "searching", conn);
  Serial.printf(" | good=%lu.%lu%% rssi=%ddBm retx=%lu/s | reports=%lu/s moving=%lu/s",
                (unsigned long)(pm / 10), (unsigned long)(pm % 10), rssi, (unsigned long)last.dup,
                (unsigned long)last.reports, (unsigned long)last.moves);
  char batt[40];
  if (battPermille >= 0) snprintf(batt, sizeof(batt), "%d%% %s", battPermille / 10, chargeName(battCharge));
  else strcpy(batt, "unknown");
  Serial.printf(" | joins=%lu lost=%lu | device=..%02X battery=%s | usb=%lu/s | led=%s | up=%s fw=%s%s board=%s\n",
                (unsigned long)totJoins, (unsigned long)totLost, (unsigned)(id.devId >> 24), batt,
                (unsigned long)usbSentLast, ledName, up, FW_VERSION, HRX_PAIRING ? "+pairing" : "", HRX_BOARD_NAME);
}

// Frame a message into the side-channel ring (loop context).
static bool sideSend(const uint8_t *msg, unsigned len) {
  uint8_t fr[2 * 100 + 3];
  if (len == 0 || len > 100 || !linkRunning || LL.slotState != 4) return false;
  const unsigned n = ll_frame(msg, len, fr);
  bool ok = false;
  __disable_irq();
  const uint16_t freeB = (uint16_t)((sideTail - sideHead - 1) & 511);
  if (n <= freeB) {
    uint16_t h = sideHead;
    for (unsigned i = 0; i < n; i++) { sideRing[h] = fr[i]; h = (h + 1) & 511; }
    sideHead = h;
    ok = true;
  }
  __enable_irq();
  return ok;
}

// Messages from the device: logged (key-exchange messages 5-9 only by type and length), bragi replies
// handled, everything offered to the pairing module. Runs whether or not a terminal is attached.
static void drainMessages() {
  char hx[2 * LL_FRAME_MAX + 1];
  while (msgTail != msgHead) {
    const Msg &m = msgq[msgTail];
    if (Serial) {
      Serial.printf("MSG <- type=%02X len=%u ", m.d[0], m.len);
      if (m.d[0] >= 5 && m.d[0] <= 9) Serial.println("(key exchange, not shown)");
      else { hex(m.d, m.len, hx); Serial.println(hx); }  // can be longer than printf's 256-byte buffer
    }
    uint8_t cmd; uint32_t val;
    const int bs = ll_bragi_reply(m.d, m.len, &cmd, &val);
    if (bs >= 0) onBragiReply(cmd, bs, val);
#if HRX_PAIRING
    pairing_on_message(m.d, m.len);
#endif
    msgTail = (uint8_t)((msgTail + 1) & 7);
  }
}

// Unpair: the record keeps the receiver's link ID, gets a fresh key and no device, like a factory record
// of the original firmware. The link stays off until a device is paired again.
static void unpair() {
  if (linkRunning) stopLink();
  keyChanging = false;
  uint8_t key[16], rec[LL_REC_LEN];
  randomBytes(key, 16);
  ll_rec_build(rec, id.haveRecord ? id.raw : nullptr, receiverLinkId(), 0xFFFFFFFFu, key, 0, nullptr, 0);
  const bool ok = rec_store(rec);
  memset(key, 0, sizeof(key)); memset(rec, 0, sizeof(rec));
  loadIdentity();
  battPermille = -1; battCharge = 0;
  Serial.printf("%s unpaired: record %s; now: %s\n", ok ? "OK" : "ERR", ok ? "written" : "write FAILED", id.why);
}

// true when everything queued on the side channel has been acknowledged by the device
static bool sideIdle() { return sideTail == sideHead && !chunkLoaded; }

static void printHelp() {
  Serial.println("HELP status | S/V/M [0|1] stats, header trace, report trace (changes only) | I identity | C <a> <b> channels");
  Serial.println("HELP K <k> <dir> RX counter | T <k> <dir> TX counter | F counter search | R restart link | L LEDs on/off");
  Serial.println("HELP J <dx> <dy> inject movement (test) | W <ms> USB report-rate test | X <hex bytes> send a side-channel message");
  Serial.println("HELP G <prop hex> read a bragi property (0F battery, 10 charging) | unpair | pair");
  Serial.println("HELP B <addr> <len> dump bootloader code (0xE0000-0xFDFFF) | U how to enter DFU (RESET button)");
}

// Drop the link long enough for the device to give up on it (its timeout is ~1 s), then start again:
// the device searches, finds us and joins afresh.
static void restartLink() {
  if (linkRunning) stopLink();
  keyChanging = false;
  if (!id.ok) return;
  delay(1500);
  memset((void *)&st, 0, sizeof(st));
  ctrLocked = false; candIdx = 0;
  cfgFromIdentity();
  startLink();
}

static char line[64];
static uint8_t lineLen;

// "X" toggles, "X 1" / "X 0" sets
static bool onOff(const char *s, bool cur) {
  for (s++; *s == ' '; s++) {}
  if (*s == '1') return true;
  if (*s == '0') return false;
  return !cur;
}

static void command(char *s) {
  while (*s == ' ') s++;
  if (!strcmp(s, "status")) { printStatus(); return; }
  if (!strcmp(s, "help") || !strcmp(s, "?")) { printHelp(); return; }
  if (!strcmp(s, "unpair")) { Serial.println("OK type 'unpair confirm' to erase the pairing; the mouse then has to be paired again"); return; }
  if (!strcmp(s, "unpair confirm")) { unpair(); return; }
  if (!strcmp(s, "pair undo")) {
#if HRX_PAIRING
    if (pairing_undo()) Serial.println("OK restoring the record from before the last pairing");
    else Serial.println("ERR nothing to undo: no pairing waiting to be verified (the device keeps only its newest key)");
#else
    Serial.println("ERR pairing is not part of this build (private module not present)");
#endif
    return;
  }
  if (!strcmp(s, "pair")) {
#if HRX_PAIRING
    pairing_start(true);
#else
    Serial.println("ERR pairing is not part of this build (private module not present)");
#endif
    return;
  }
  switch (s[0]) {
    case 'S': traceStats = onOff(s, traceStats); Serial.printf("OK stats %s\n", traceStats ? "on" : "off"); break;
    case 'V': traceHdr = onOff(s, traceHdr);     Serial.printf("OK header trace %s\n", traceHdr ? "on" : "off"); break;
    case 'M': traceRep = onOff(s, traceRep);     Serial.printf("OK report trace %s\n", traceRep ? "on" : "off"); break;
    case 'I': printIdentity(); break;
    case 'F': forceSearch = true; Serial.println("OK counter search restarted"); break;
    case 'R': Serial.println("OK restarting the link"); restartLink(); break;
    case 'L': ledsOn = onOff(s, ledsOn); Serial.printf("OK LEDs %s\n", ledsOn ? "on" : "off"); break;
    case 'C': {
      int a, b;
      if (sscanf(s + 1, "%d %d", &a, &b) == 2 && a >= 2 && a <= 80 && b >= 2 && b <= 80) {
        __disable_irq(); LL.chA = (uint8_t)a; LL.chB = (uint8_t)b; __enable_irq();
        Serial.printf("OK channels %d/%d\n", a, b);
      } else Serial.println("ERR C <a> <b>, both 2..80");
      break;
    }
    case 'K': {
      int k, d;
      if (sscanf(s + 1, "%d %d", &k, &d) == 2 && k >= -8 && k <= 8 && (d == 0 || d == 1)) {
        __disable_irq(); ctrK = (int8_t)k; rxDir = (uint8_t)d; ctrLocked = true; micFailRun = 0; __enable_irq();
        Serial.printf("OK counter 2N+phase%+d dir=%d\n", k, d);
      } else Serial.println("ERR K <k -8..8> <dir 0|1>");
      break;
    }
    case 'T': {
      int k, d;
      if (sscanf(s + 1, "%d %d", &k, &d) == 2 && k >= -8 && k <= 8 && (d == 0 || d == 1)) {
        txK = (int8_t)k; txDir = (uint8_t)d;
        Serial.printf("OK TX counter 2N+phase%+d dir=%d\n", k, d);
      } else Serial.println("ERR T <k -8..8> <dir 0|1>");
      break;
    }
    case 'J': {
      int dx, dy;
      if (sscanf(s + 1, "%d %d", &dx, &dy) == 2 && dx >= -2000 && dx <= 2000 && dy >= -2000 && dy <= 2000) {
        __disable_irq(); accX += dx; accY += dy; mouseDirty = true; __enable_irq();
        Serial.printf("OK injected %d %d\n", dx, dy);
      } else Serial.println("ERR J <dx> <dy>, each -2000..2000");
      break;
    }
    case 'G': {
      unsigned prop;
      if (sscanf(s + 1, "%x", &prop) == 1 && prop < 0x100) {
        if (bragiGet(BR_USER, (uint8_t)prop)) Serial.printf("OK asked for property %02X\n", prop);
        else Serial.println("ERR device not connected or a request is in flight");
      } else Serial.println("ERR G <property, hex>");
      break;
    }
    case 'W': {
      int ms;
      if (sscanf(s + 1, "%d", &ms) == 1 && ms >= 100 && ms <= 5000) {
        wiggleTotal0 = usbTotal; wiggleMs = (uint32_t)ms; wiggleUntil = millis() + ms; wiggleReport = true;
        Serial.printf("OK wiggling 1 count for %d ms\n", ms);
      } else Serial.println("ERR W <ms 100..5000>");
      break;
    }
    case 'X': {
      uint8_t msg[64]; unsigned n = 0; int hi = -1;
      for (const char *c = s + 1; *c && n < sizeof(msg); c++) {
        int v = (*c >= '0' && *c <= '9') ? *c - '0' : (*c >= 'a' && *c <= 'f') ? *c - 'a' + 10 :
                (*c >= 'A' && *c <= 'F') ? *c - 'A' + 10 : -1;
        if (v < 0) continue;
        if (hi < 0) hi = v; else { msg[n++] = (uint8_t)(hi << 4 | v); hi = -1; }
      }
      char hx[2 * 64 + 1]; hex(msg, (uint8_t)n, hx);
      if (n && hi < 0 && sideSend(msg, n)) Serial.printf("MSG -> type=%02X len=%u %s\n", msg[0], n, hx);
      else Serial.println("ERR X <hex bytes>: whole bytes, device connected, room in the queue");
      break;
    }
    case 'B': {
      // read-only hex dump of the bootloader's code, to study how it decides to enter DFU. The range
      // stops short of the MBR parameter page (0xFE000) and the bootloader settings; the pairing
      // record (0xDD000) is outside it.
      unsigned long a, n;
      if (sscanf(s + 1, "%lx %lx", &a, &n) == 2 && a >= 0xE0000 && n > 0 && n <= 0x1000 && a + n <= 0xFE000) {
        char hx[2 * 32 + 1];
        for (unsigned long o = 0; o < n; o += 32) {
          const uint8_t k = (uint8_t)(n - o < 32 ? n - o : 32);
          hex((const uint8_t *)(a + o), k, hx);
          Serial.printf("BL %05lX ", a + o);
          Serial.println(hx);
        }
        Serial.println("BL end");
      } else Serial.println("ERR B <addr hex> <len hex>, inside 0xE0000-0xFDFFF, len <= 0x1000");
      break;
    }
    case 'U':
      // The dongle's Nordic Open bootloader enters DFU only after a pin reset (RESETREAS.RESETPIN) or with
      // no valid application: its GPREGRET (0xB1) entry is compiled out (the check returns 0 at 0xE5414
      // and nothing reads GPREGRET), so software cannot start DFU. Say so instead of resetting for nothing.
      Serial.println("ERR this dongle's bootloader enters DFU only on its RESET button: press RESET, then flash");
      break;
    case 0: break;
    default: Serial.printf("ERR unknown command '%s' (try help)\n", s); break;
  }
}

// ---------------------------------------------------------------- LED + button, every loop pass
static void updateLeds(uint32_t now) {
  static uint32_t lastMoves, activityUntil;
  static uint32_t downSince;
  static bool wasDown, longFired;

  // button: debounced by the 1 ms loop and the 30 ms short-press minimum
  const bool down = boardButtonDown();
  if (down && !wasDown) { downSince = now; longFired = false; }
  const uint32_t held = down ? now - downSince : 0;
  if (down && held >= 3000 && !longFired) longFired = true;           // shown by the LED; acts on release
  const bool pairHold = HRX_PAIRING && down && held >= 8000;           // shown by the LED
  if (!down && wasDown) {
    const uint32_t len = now - downSince;
#if HRX_PAIRING
    if (longFired && len >= 8000) { if (Serial) Serial.println("BUTTON 8 s: pairing"); pairing_start(true); }
    else
#endif
    if (longFired) { if (Serial) Serial.println("BUTTON long press: restarting the link"); restartLink(); }
    else if (len >= 30) { ledsOn = !ledsOn; if (Serial) Serial.printf("BUTTON LEDs %s\n", ledsOn ? "on" : "off"); }
  }
  wasDown = down;

  // activity: LED1 for 30 ms after reports with movement or a button change
  const uint32_t mv = movesTotal;
  if (mv != lastMoves) { activityUntil = now + 30; lastMoves = mv; }

  LedState ls;
  if (pairHold)                   ls = LS_HOLD_PAIR;
  else if (down && longFired)     ls = LS_HOLD_RESTART;
#if HRX_PAIRING
  else if (pairing_active())      ls = LS_PAIRING;
#endif
  else if (!ledsOn)               ls = LS_OFF;
  else if (!id.ok)                ls = LS_UNPAIRED;
  else if (!linkRunning || LL.slotState != 4) ls = LS_SEARCHING;
  else if (goodPermille() < 900)  ls = LS_POOR;
  else                            ls = LS_OK;
  ledName = boardShow(ls, now, (int32_t)(activityUntil - now) > 0);
}

#if HRX_PAIRING
#include "pairing_private.h"
#endif

void setup() {
  bootResetReas = readResetReason();   // the core's init() saved and cleared RESETREAS before setup()
  bootGpregret = NRF_POWER->GPREGRET;
  bootMs = millis();
  CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
  DWT->CYCCNT = 0;
  DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
  boardInit();

  usbHid.begin();
  Serial.begin(115200);
  if (TinyUSBDevice.mounted()) { TinyUSBDevice.detach(); delay(10); TinyUSBDevice.attach(); }

  loadIdentity();
  if (id.ok) { cfgFromIdentity(); startLink(); }
}

void loop() {
  static uint32_t lastStat, lastIdent;
  const uint32_t now = millis();
  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\r' || c == '\n') { line[lineLen] = 0; command(line); lineLen = 0; }
    else if (lineLen < sizeof(line) - 1) line[lineLen++] = c;
  }
  pumpMouse();

  const bool c = linkRunning && LL.slotState == 4;
  if (c && !wasConnected) connSince = now;
  wasConnected = c;

  if (now - lastStat >= 1000) {
    lastStat = now;
    snapshot();
    if (Serial && traceStats && linkRunning) printStats();
  }
  if (Serial) {
    drainEvents();
    if (now - lastIdent > 10000 || lastIdent == 0) { lastIdent = now; printIdentity(); }
  } else {
    evTail = evHead;   // nobody listening: drop events
  }
  drainMessages();
  pollBattery(now, c);
#if HRX_PAIRING
  pairing_tick(now);
#endif
  if (wiggleReport && (int32_t)(now - wiggleUntil) >= 0) {
    wiggleReport = false;
    const uint32_t n = usbTotal - wiggleTotal0;
    if (Serial) Serial.printf("WIGGLE %lu reports in %lu ms = %lu/s\n", (unsigned long)n, (unsigned long)wiggleMs,
                              (unsigned long)(n * 1000 / wiggleMs));
  }
  updateLeds(now);
  yield();   // no fixed delay: a report goes out in every USB frame (1 ms) that has something to send
}
