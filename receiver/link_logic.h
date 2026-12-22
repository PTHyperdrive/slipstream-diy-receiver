// Hardware-free parts of the open receiver's link: beacon schedule, header/ACK handling and report
// parsing. Shared by receiver.ino and the host test (tools/test_link_logic.c), so the test runs the
// code that ships. Behaviour follows docs/PROTOCOL.md ("Roles, sync and acquisition",
// "Acknowledgement and retransmission", "Over-the-air frame").
#pragma once
#include <stdint.h>
#include <string.h>

#define LL_LINK_CONST 0xED8Au   // single-mode template constant carried by 0x6 beacons

typedef struct {
  uint32_t linkId, devId;
  uint8_t  chA, chB;
  uint8_t  rot[2];        // beacon rotation, one per phase
  uint8_t  slotState;     // 1 listening, 4 connected
  uint8_t  joinReplies;   // 0xB answers still to send
  uint8_t  sn, peerNesn, expSn, heard;   // 0 or 8 like the original; heard 0/1
  // our payload ARQ: sn above is the SN of the payload in flight
  uint8_t  dataPending;   // set by the caller: the next payload carries side data not yet acknowledged
  uint8_t  txInFlight;    // a payload went out with the data bit and is not acknowledged yet
  uint8_t  peerKnown;     // a non-join packet since the join has told us the peer's real NESN
  uint32_t txAcks;        // acknowledgements received (the caller watches it change)
  // pairing mode (docs/PROTOCOL.md beacon table): 0xD beacons carry the pairing tag and any join is accepted
  uint8_t  pairing;
  uint16_t pairTag;
  // optional header hooks (NULL = unused). hdrTx may claim the header of an odd frame that would otherwise
  // carry a rotation beacon; hdrRx sees every good device header while connected, hdrMiss every lost one.
  int  (*hdrTx)(void *ctx, uint8_t *t, uint8_t *a, uint8_t *b);
  void (*hdrRx)(void *ctx, uint8_t h0, uint8_t h1, uint8_t h2);
  void (*hdrMiss)(void *ctx);
  void *hdrCtx;
} LinkLogic;

static inline void ll_init(LinkLogic *L, uint32_t linkId, uint32_t devId, uint8_t chA, uint8_t chB) {
  memset(L, 0, sizeof(*L));
  L->linkId = linkId; L->devId = devId; L->chA = chA; L->chB = chB; L->slotState = 1;
  L->pairTag = 0xDEF0;   // sent as F0 DE, the default tag of an unpaired slot
}

// Header of the receiver's packet for exchange (n, p).
static inline void ll_build_header(LinkLogic *L, uint8_t *h, uint64_t n, uint8_t p) {
  uint8_t t = 0, a = 0, b = 0;
  const uint8_t lo = (uint8_t)n;
  const int joinReply = L->joinReplies != 0;
  if (L->joinReplies) {
    L->joinReplies--;
    t = 0xB0; a = 0; b = (uint8_t)(L->devId >> 24);
  } else {
    int done = 1;
    switch (lo & 0x0F) {
      case 3:  t = 0x90; a = (uint8_t)(n >> 8);  b = (uint8_t)(n >> 16); break;
      case 5:  t = 0x90; a = (uint8_t)(n >> 24); b = (uint8_t)(n >> 32) & 0x0F; break;
      case 8:
        if ((lo & 0x10) == 0) { t = 0xA0; a = L->chA; b = lo; }
        else                  { t = 0x80; a = (uint8_t)(L->chA | (p << 7)); b = (uint8_t)(L->chB | 0x80); }
        break;
      case 15: t = 0xE0; a = 0; b = 0; break;
      case 4: {
        uint8_t k = lo >> 4;
        if (k < 6) {
          uint16_t v = 0;
          if (k == 0) v = (uint16_t)L->devId;          // slot 0 device ID, bytes 0-1
          if (k == 3) v = (uint16_t)(L->devId >> 16);  // slot 0 device ID, bytes 2-3
          t = 0x70; a = (uint8_t)v; b = (uint8_t)(v >> 8);
          break;
        }
        done = 0; break;
      }
      default: done = 0; break;
    }
    // odd frames: an optional header-channel user gets the slot first (we never send channel switches)
    if (!done && (n & 1) && L->hdrTx && L->hdrTx(L->hdrCtx, &t, &a, &b)) done = 1;
    // pairing mode: the pairing tag on frames with bit 1 clear, the rotation on the others
    if (!done && L->pairing && !(n & 2)) { t = 0xD0; a = (uint8_t)L->pairTag; b = (uint8_t)(L->pairTag >> 8); done = 1; }
    if (!done) {
      switch (L->rot[p]) {
        case 0:  t = 0x40; a = (uint8_t)L->linkId;         b = (uint8_t)(L->linkId >> 8);  L->rot[p] = 1; break;
        case 1:  t = 0x50; a = (uint8_t)(L->linkId >> 16); b = (uint8_t)(L->linkId >> 24); L->rot[p] = 2; break;
        // Deviation from the original receiver: it skips 0x8 here while no device is connected, so a
        // searching device only gets channels every 32 frames and sometimes hops away first. A device
        // ignores 0x8 until it has seen 0x4/0x5/0x6, so sending it every rotation is harmless.
        case 2:  t = 0x60; a = (uint8_t)LL_LINK_CONST;     b = (uint8_t)(LL_LINK_CONST >> 8);
                 L->rot[p] = 3; break;
        default: t = 0x80; a = (uint8_t)(L->chA | (p << 7)); b = (uint8_t)(L->chB | 0x80); L->rot[p] = 0; break;
      }
    }
  }
  // status nibble for slot 0: bit0 heard, bit1 data, bit2 NESN, bit3 SN. A new payload takes the peer's
  // last NESN as its SN and keeps it until the peer's NESN moves on (acknowledged).
  uint8_t s = (uint8_t)(L->expSn ? 4 : 0);
  if (L->slotState == 4) {
    s |= L->heard;
    // no data until the peer's NESN is known: right after a join it expects SN 1, and our reset copy (0)
    // would make it drop the payload as a duplicate while we took its unchanged NESN for an ACK
    if (L->dataPending && L->peerKnown && !joinReply) {
      if (!L->txInFlight) { L->txInFlight = 1; L->sn = L->peerNesn; }
      s |= 2;
    }
    s |= L->sn;
  }
  h[0] = (uint8_t)(t | s); h[1] = a; h[2] = b;
}

// Header of a good (CRC-checked) device packet. Returns 1 if the payload is new data.
// *joined is set when this packet joined the device.
static inline int ll_on_rx(LinkLogic *L, uint8_t h0, uint8_t h1, uint8_t h2, int *joined) {
  const uint8_t type = h0 & 0xF0, fl = h0 & 0x0F;
  (void)h1;
  *joined = 0;
  if (type == 0xB0 && (h2 == (uint8_t)(L->devId >> 24) || L->pairing)) {
    // A join request means the device has (re)started its side of the link with fresh ARQ bits, also
    // when we still count it as connected (it missed our replies), so ours restart with it.
    if (L->slotState != 4) *joined = 1;
    L->slotState = 4; L->sn = 0; L->peerNesn = 0; L->expSn = 8; L->heard = 0; L->txInFlight = 0; L->peerKnown = 0;
    L->joinReplies = 3;
  }
  int newData = 0;
  if (L->slotState == 4) {
    L->peerNesn = (fl & 4) ? 8 : 0;
    if (type != 0xB0) L->peerKnown = 1;
    if (L->txInFlight && L->peerNesn != L->sn) { L->txInFlight = 0; L->txAcks++; }
    if (fl & 2) {
      if (L->expSn == (fl & 8)) { L->expSn = (uint8_t)(~fl & 8); newData = 1; }
      else newData = -1;   // duplicate
    }
    L->heard = 1;
    if (L->hdrRx) L->hdrRx(L->hdrCtx, h0, h1, h2);
  }
  return newData;
}

static inline void ll_on_miss(LinkLogic *L) { L->heard = 0; if (L->hdrMiss) L->hdrMiss(L->hdrCtx); }

static inline void ll_lost(LinkLogic *L) {
  L->slotState = 1; L->joinReplies = 0; L->expSn = 0; L->sn = 0; L->peerNesn = 0; L->heard = 0;
  L->txInFlight = 0; L->peerKnown = 0;
}

// Decrypted 21-byte device payload -> mouse movement. Returns the report type (0 = none).
typedef struct { uint16_t buttons; int16_t dx, dy; int8_t wheel, pan; uint8_t sideLen; } LLReport;
static const uint8_t LL_REPORT_LEN[8] = {0, 7, 16, 9, 10, 14, 15, 2};

static inline uint8_t ll_parse(const uint8_t *pl, LLReport *r) {
  memset(r, 0, sizeof(*r));
  r->sideLen = (pl[0] >> 1) & 0x1F;
  if (!(pl[0] & 1)) return 0;
  const uint8_t type = pl[1] & 0x7F;
  const uint8_t *d = pl + 2;
  if (type == 1 || type == 3 || type == 4) {
    r->buttons = (uint16_t)(d[0] | (d[1] << 8));
    r->dx = (int16_t)(d[2] | (d[3] << 8));
    r->dy = (int16_t)(d[4] | (d[5] << 8));
    r->wheel = (int8_t)d[6];
    if (type == 4) r->pan = (int8_t)d[7];
  }
  return type ? type : 0xFF;
}

// ---------------------------------------------------------------- side-channel messages
// Both directions carry a byte stream in the payload's side data (byte 0 bits 1-5 = length). Messages on
// it are [type][data...] followed by a CRC-8 (poly 0x31, init 0xFF, no final XOR) over type+data, with
// 0x1B and 0x17 escaped as 0x1B, ~byte, and 0x17 ending the frame.
#define LL_FRAME_END 0x17
#define LL_FRAME_ESC 0x1B
#define LL_FRAME_MAX 160

static inline uint8_t ll_crc8(const uint8_t *d, unsigned n) {
  uint8_t c = 0xFF;
  while (n--) {
    c ^= *d++;
    for (int i = 0; i < 8; i++) c = (c & 0x80) ? (uint8_t)((c << 1) ^ 0x31) : (uint8_t)(c << 1);
  }
  return c;
}

// Frame one message into out (room for 2 * len + 3 bytes). Returns the frame length.
static inline unsigned ll_frame(const uint8_t *msg, unsigned len, uint8_t *out) {
  unsigned o = 0;
  const uint8_t crc = ll_crc8(msg, len);
  for (unsigned i = 0; i <= len; i++) {
    const uint8_t b = i < len ? msg[i] : crc;
    if (b == LL_FRAME_ESC || b == LL_FRAME_END) { out[o++] = LL_FRAME_ESC; out[o++] = (uint8_t)~b; }
    else out[o++] = b;
  }
  out[o++] = LL_FRAME_END;
  return o;
}

typedef struct { uint8_t buf[LL_FRAME_MAX]; uint16_t len; uint8_t last; uint32_t good, bad; } LLDeframer;

// Feed one received byte. Returns the message length (type + data, CRC removed) when a frame with a good
// CRC has just completed, its bytes in D->buf; -1 otherwise.
static inline int ll_deframe(LLDeframer *D, uint8_t b) {
  if (D->len >= LL_FRAME_MAX) D->len = 0;   // overlong: drop it
  int r = -1;
  if (b == LL_FRAME_END) {
    if (D->len >= 2) {
      if (ll_crc8(D->buf, D->len) == 0) { r = D->len - 1; D->good++; }
      else D->bad++;
    }
    D->len = 0;
  } else if (b != LL_FRAME_ESC) {
    D->buf[D->len++] = D->last == LL_FRAME_ESC ? (uint8_t)~b : b;
  }
  D->last = b;
  return r;
}

// ---------------------------------------------------------------- bragi over the side channel
// A bragi request to the device travels as side message type 0x01 followed by the bragi packet: byte 0 =
// 0x08 (reply wanted), byte 1 = command, then arguments. The device answers with side message type 0x02
// (0x0F if its bragi reply size is not 64): [0x02][0][command][status][value, little endian], trailing
// zero bytes cut off. Measured on the mouse: GET 0x0F -> 02 00 02 00 20 03 (800 = 80.0 %).
#define LL_MSG_BRAGI_REQ   0x01
#define LL_MSG_BRAGI_REPLY 0x02
#define LL_MSG_BRAGI_REPLY_ALT 0x0F
#define LL_BRAGI_GET       0x02
#define LL_PROP_BATTERY    0x0F   // battery level in tenths of a percent (0..1000)
#define LL_PROP_CHARGE     0x10   // 1 charging, 2 discharging, 3 fully charged

// Request message for GET <prop>; returns its length.
static inline unsigned ll_bragi_get(uint8_t prop, uint8_t *msg) {
  msg[0] = LL_MSG_BRAGI_REQ; msg[1] = 0x08; msg[2] = LL_BRAGI_GET; msg[3] = prop;
  return 4;
}

// Parses a reply message. Returns the bragi status (0 = ok) and fills *cmd and *value, or -1 if msg is
// not a bragi reply.
static inline int ll_bragi_reply(const uint8_t *msg, unsigned len, uint8_t *cmd, uint32_t *value) {
  if (len < 3 || (msg[0] != LL_MSG_BRAGI_REPLY && msg[0] != LL_MSG_BRAGI_REPLY_ALT) || (msg[1] & 7) != 0) return -1;
  *cmd = (uint8_t)(msg[2] & 0x7F);
  *value = 0;
  for (unsigned i = 4; i < len && i < 8; i++) *value |= (uint32_t)msg[i] << (8 * (i - 4));
  return len > 3 ? msg[3] : 0;
}

// ---------------------------------------------------------------- pairing record (docs/PROTOCOL.md, Persistent data)
// 0x84 bytes, the same layout the original receiver firmware keeps at 0xDD000 and 0xDE000, so a record
// written here is also accepted by that firmware (its check value at 0x7D is stored as 0).
#define LL_REC_LEN 0x84

static inline uint32_t ll_get32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static inline void ll_put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }

// old: the current valid record (fields this code does not know are kept) or NULL for factory defaults.
// dev: the device's identity block (VID u32, PID u16, 2, n, n serial bytes; devLen = 8 + n) or NULL to keep
// the old one. A record with paired = 0 has no device and no device ID.
static inline void ll_rec_build(uint8_t *r, const uint8_t *old, uint32_t linkId, uint32_t devId,
                                const uint8_t *key, int paired, const uint8_t *dev, uint8_t devLen) {
  memset(r, 0, LL_REC_LEN);
  if (old) memcpy(r, old, 0x7D);
  else {
    r[4] = 5; r[5] = 6; r[6] = 0x7E;            // version field of the original firmware's record
    r[0x2E] = 4;
    r[0x37] = 3; r[0x38] = 0x21;                // empty device list
  }
  ll_put32(r + 0x00, 1);
  ll_put32(r + 0x08, 0);                        // single-device mode
  r[0x0C] = paired ? 1 : 0;
  ll_put32(r + 0x0D, linkId);
  ll_put32(r + 0x11, paired ? devId : 0xFFFFFFFFu);
  memset(r + 0x15, 0xFF, 8);                    // multipoint slots unused
  r[0x1D] = 1;
  memcpy(r + 0x1E, key, 16);
  if (dev && devLen >= 8 && devLen <= 24 && dev[7] == devLen - 8) {
    memset(r + 0x37, 0, 0x53 - 0x37);
    r[0x37] = (uint8_t)(3 + devLen); r[0x38] = 0x21; r[0x39] = 0; r[0x3A] = 1;
    memcpy(r + 0x3B, dev, devLen);
  } else if (!paired) {
    memset(r + 0x37, 0, 0x53 - 0x37);
    r[0x37] = 3; r[0x38] = 0x21;
  }
  memset(r + 0x53, 0, LL_REC_LEN - 0x53);       // includes the check value at 0x7D
}
