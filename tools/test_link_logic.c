// Host test for receiver/link_logic.h (the code the open receiver ships). Expectations come from the
// protocol rules in docs/PROTOCOL.md, written out here independently of the implementation.
// Build + run:  gcc -O2 -Wall -Wextra -o build/test_link_logic tools/test_link_logic.c && build/test_link_logic
#include <stdio.h>
#include <stdlib.h>
#include "../receiver/link_logic.h"

static int checks, failures;
#define CHECK(cond, ...) do { checks++; if (!(cond)) { failures++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static const uint32_t LINK = 0x44332211u, DEV = 0x88776655u;
static const uint8_t CHA = 50, CHB = 76;

static void header(LinkLogic *L, uint64_t n, uint8_t p, uint8_t h[3]) { ll_build_header(L, h, n, p); }

// 1. fixed-position beacons (unconnected)
static void test_fixed_beacons(void) {
  for (uint64_t base = 0x12345600ull; base < 0x12345600ull + 0x400; base++) {
    for (uint8_t p = 0; p < 2; p++) {
      LinkLogic L; ll_init(&L, LINK, DEV, CHA, CHB);
      uint8_t h[3]; header(&L, base, p, h);
      const uint8_t lo = (uint8_t)base, t = h[0] >> 4;
      CHECK((h[0] & 0x0F) == 0, "status nibble must be 0 before a join, n=%llx", (unsigned long long)base);
      if ((lo & 0x0F) == 3) CHECK(t == 0x9 && h[1] == (uint8_t)(base >> 8) && h[2] == (uint8_t)(base >> 16), "nibble 3 -> 0x9 N bytes 1,2");
      else if ((lo & 0x0F) == 5) CHECK(t == 0x9 && h[1] == (uint8_t)(base >> 24) && h[2] == ((uint8_t)(base >> 32) & 0xF), "nibble 5 -> 0x9 N bytes 3,4");
      else if ((lo & 0x1F) == 0x08) CHECK(t == 0xA && h[1] == CHA && h[2] == lo, "0x08 -> 0xA scan channel + N byte 0");
      else if ((lo & 0x1F) == 0x18) CHECK(t == 0x8 && h[1] == (CHA | (p << 7)) && h[2] == (CHB | 0x80), "0x18 -> 0x8 channels + phase");
      else if ((lo & 0x0F) == 15) CHECK(t == 0xE, "nibble 15 -> 0xE");
      else if ((lo & 0x0F) == 4 && (lo >> 4) < 6) {
        uint8_t k = lo >> 4;
        uint16_t want = k == 0 ? (uint16_t)DEV : k == 3 ? (uint16_t)(DEV >> 16) : 0;
        CHECK(t == 0x7 && h[1] == (uint8_t)want && h[2] == (uint8_t)(want >> 8), "nibble 4, k=%u -> 0x7 slot ID", k);
      } else CHECK(t == 0x4, "first rotation beacon must be 0x4 (got %X) n=%llx", t, (unsigned long long)base);
    }
  }
}

// 2. rotation: 4,5,6,8 whether or not a device is connected (the original skips 8 while unconnected;
//    see link_logic.h); independent per phase; values
static void test_rotation(void) {
  LinkLogic L; ll_init(&L, LINK, DEV, CHA, CHB);
  const uint8_t want[] = {0x4, 0x5, 0x6, 0x8, 0x4, 0x5};
  uint8_t h[3];
  for (int i = 0; i < 6; i++) {
    header(&L, 0x1001, 0, h);   // 0x1001: nibble 1, rotation frame
    CHECK((h[0] >> 4) == want[i], "unconnected rotation step %d: want %X got %X", i, want[i], h[0] >> 4);
    if ((h[0] >> 4) == 0x4) CHECK(h[1] == 0x11 && h[2] == 0x22, "0x4 carries link ID bytes 0,1");
    if ((h[0] >> 4) == 0x5) CHECK(h[1] == 0x33 && h[2] == 0x44, "0x5 carries link ID bytes 2,3");
    if ((h[0] >> 4) == 0x6) CHECK(h[1] == 0x8A && h[2] == 0xED, "0x6 carries the 0xED8A constant");
    if ((h[0] >> 4) == 0x8) CHECK(h[1] == CHA && h[2] == (CHB | 0x80), "0x8 carries channels A/B, phase 0");
  }
  header(&L, 0x1001, 1, h);
  CHECK((h[0] >> 4) == 0x4, "phase 1 has its own rotation");
  int j; ll_on_rx(&L, 0xB0, 0, (uint8_t)(DEV >> 24), &j);
  for (int i = 0; i < 3; i++) header(&L, 0x1001, 0, h);   // join replies
  L.rot[0] = 0;
  const uint8_t wantc[] = {0x4, 0x5, 0x6, 0x8, 0x4};
  for (int i = 0; i < 5; i++) {
    header(&L, 0x1001, 0, h);
    CHECK((h[0] >> 4) == wantc[i], "connected rotation step %d: want %X got %X", i, wantc[i], h[0] >> 4);
  }
}

// 3. a searching device on channel A must see 0x4, 0x5, 0x6 and then 0x8 within 34 packets, from
//    any starting frame (it hops after 34 packets without locking)
static void test_lock_window(void) {
  for (uint32_t start = 0; start < 512; start++) {
    LinkLogic L; ll_init(&L, LINK, DEV, CHA, CHB);
    for (uint32_t warm = 0; warm < (start % 7); warm++) { uint8_t h[3]; header(&L, 0x2000 + warm, 0, h); }
    int seen = 0, locked = -1;
    for (int i = 0; i < 34 && locked < 0; i++) {
      uint8_t h[3]; header(&L, 0x77770000ull + start + i, 0, h);
      uint8_t t = h[0] >> 4;
      if (t == 0x4) seen |= 1;
      if (t == 0x5) seen |= 2;
      if (t == 0x6) seen |= 4;
      if (t == 0x8 && seen == 7) locked = i;
    }
    CHECK(locked >= 0, "device starting at frame offset %u never locks within 34 packets", start);
  }
}

// 4. a locked device reconstructs N within 32 frames using only the device-side rules
static void test_counter_learning(void) {
  srand(7);
  for (int trial = 0; trial < 300; trial++) {
    uint64_t n0 = ((uint64_t)(rand() & 0xF) << 32) | (((uint64_t)rand() << 16) ^ (uint64_t)rand());
    LinkLogic L; ll_init(&L, LINK, DEV, CHA, CHB);
    uint64_t dev = 0; int have = 0;   // bit0 byte0, bit1 bytes1-2, bit2 bytes3-4
    int frames = -1;
    for (int f = 0; f < 64 && frames < 0; f++) {
      uint64_t n = n0 + f;
      if (have & 1) dev++;            // device increments its copy every frame once it has byte 0
      for (uint8_t p = 0; p < 2; p++) {
        uint8_t h[3]; header(&L, n, p, h);
        uint8_t t = h[0] >> 4;
        if (t == 0xA) { dev = (dev & ~0xFFull) | h[2]; have |= 1; }
        if (t == 0x9 && (have & 1) && (dev & 0xF) == 3) { dev = (dev & ~0xFFFF00ull) | ((uint64_t)h[1] << 8) | ((uint64_t)h[2] << 16); have |= 2; }
        if (t == 0x9 && (have & 1) && (dev & 0xF) == 5) { dev = (dev & 0xFFFFFFull) | ((uint64_t)h[1] << 24) | ((uint64_t)h[2] << 32); have |= 4; }
      }
      if (have == 7) frames = f + 1;
      if (have == 7) CHECK(dev == n, "trial %d: device copy %llx != N %llx", trial, (unsigned long long)dev, (unsigned long long)n);
    }
    CHECK(frames > 0 && frames <= 48, "trial %d: N not learned within 48 frames (%d)", trial, frames);
  }
}

// 5. join and acknowledgements
static void test_join_ack(void) {
  LinkLogic L; ll_init(&L, LINK, DEV, CHA, CHB);
  int joined; uint8_t h[3];
  CHECK(ll_on_rx(&L, 0xB0, 0, 0x12, &joined) == 0 && !joined && L.slotState == 1, "join with the wrong tag must be ignored");
  CHECK(ll_on_rx(&L, 0x42, 0x55, 0x66, &joined) == 0 && L.slotState == 1, "data before a join must be ignored");
  ll_on_rx(&L, 0xB0, 0, (uint8_t)(DEV >> 24), &joined);
  CHECK(joined && L.slotState == 4, "join request with device ID byte 3 joins the slot");
  for (int i = 0; i < 3; i++) {
    header(&L, 0x5001, 0, h);
    CHECK((h[0] >> 4) == 0xB && h[1] == 0 && h[2] == (uint8_t)(DEV >> 24), "join reply %d", i);
    CHECK((h[0] & 4) && !(h[0] & 8) && !(h[0] & 2), "after a join: NESN=1, SN=0, no data");
  }
  header(&L, 0x5001, 0, h);
  CHECK((h[0] >> 4) != 0xB, "only 3 join replies");
  CHECK((h[0] & 1) == 1, "heard bit set after the join request was received");
  // device sends data SN=1 (what it gets from our NESN=1)
  CHECK(ll_on_rx(&L, 0x40 | 8 | 2, 0x55, 0x66, &joined) == 1, "data SN=1 accepted");
  header(&L, 0x5001, 0, h);
  CHECK(!(h[0] & 4), "NESN flips to 0 after accepting SN=1");
  CHECK(ll_on_rx(&L, 0x40 | 8 | 2, 0x55, 0x66, &joined) == -1, "repeat of SN=1 is a duplicate");
  CHECK(ll_on_rx(&L, 0x40 | 0 | 2, 0x55, 0x66, &joined) == 1, "data SN=0 accepted next");
  header(&L, 0x5001, 0, h);
  CHECK(h[0] & 4, "NESN back to 1");
  CHECK(ll_on_rx(&L, 0x40 | 4 | 1, 0x55, 0x66, &joined) == 0, "header without the data bit carries no data");
  CHECK(L.peerNesn == 8, "peer NESN recorded");
  // a repeated join request (the device missed our replies) restarts the ARQ bits on our side too
  CHECK(ll_on_rx(&L, 0x40 | 8 | 2, 0x55, 0x66, &joined) == 1 && L.expSn == 0, "data SN=1 accepted again");
  CHECK(ll_on_rx(&L, 0xB0, 0, (uint8_t)(DEV >> 24), &joined) == 0 && !joined, "re-join is not a new join event");
  CHECK(L.slotState == 4 && L.expSn == 8 && L.sn == 0 && L.peerNesn == 0 && L.joinReplies == 3,
        "re-join resets SN/NESN and queues 3 join replies");
  for (int i = 0; i < 3; i++) {
    header(&L, 0x5001, 0, h);
    CHECK((h[0] >> 4) == 0xB && (h[0] & 4) && !(h[0] & 8), "re-join reply %d with NESN=1, SN=0", i);
  }
  ll_on_miss(&L);
  header(&L, 0x5001, 0, h);
  CHECK((h[0] & 1) == 0, "heard bit clear after a missed packet");
  ll_lost(&L);
  header(&L, 0x5001, 0, h);
  CHECK(L.slotState == 1 && (h[0] & 0x0F) == 0, "lost link returns to listening with a clean status");
}

// 6. payload parsing
static void test_parse(void) {
  uint8_t pl[21] = {0};
  LLReport r;
  const uint8_t m1[] = {0x01, 0x01, 0x03, 0x00, 0xFE, 0xFF, 0x10, 0x00, 0x01};
  memcpy(pl, m1, sizeof(m1));
  CHECK(ll_parse(pl, &r) == 1 && r.buttons == 3 && r.dx == -2 && r.dy == 16 && r.wheel == 1, "type 1 mouse report");
  memset(pl, 0, sizeof(pl));
  const uint8_t m4[] = {0x01, 0x04, 0x01, 0x00, 0x00, 0x01, 0x00, 0xFF, 0xFF, 0x02, 0x34, 0x12};
  memcpy(pl, m4, sizeof(m4));
  CHECK(ll_parse(pl, &r) == 4 && r.dx == 256 && r.dy == -256 && r.wheel == -1 && r.pan == 2, "type 4 report with tilt");
  memset(pl, 0, sizeof(pl)); pl[0] = 0x06;
  CHECK(ll_parse(pl, &r) == 0 && r.sideLen == 3, "side data only");
  memset(pl, 0, sizeof(pl)); pl[0] = 0x81; pl[1] = 0x81;
  CHECK(ll_parse(pl, &r) == 1, "report type masks bit 7");
}

// 7. our payload ARQ: data bit + SN from the peer's NESN, held until the peer's NESN moves on
static void test_tx_arq(void) {
  LinkLogic L; ll_init(&L, LINK, DEV, CHA, CHB);
  int j; uint8_t h[3];
  L.dataPending = 1;
  header(&L, 0x5001, 0, h);
  CHECK(!(h[0] & 2), "no data bit before a join");
  ll_on_rx(&L, 0xB0, 0, (uint8_t)(DEV >> 24), &j);
  for (int i = 0; i < 3; i++) {                                 // join replies: peer NESN not known yet
    header(&L, 0x5001, 0, h);
    CHECK(!(h[0] & 2) && !L.txInFlight, "no data in join reply %d", i);
  }
  header(&L, 0x5001, 0, h);
  CHECK(!(h[0] & 2), "no data before the first packet after the join");
  ll_on_rx(&L, 0xB0, 0, (uint8_t)(DEV >> 24), &j);               // a repeated join request does not count
  for (int i = 0; i < 4; i++) header(&L, 0x5001, 0, h);
  CHECK(!(h[0] & 2), "a join request does not reveal the peer NESN");
  ll_on_rx(&L, 0x40 | 4, 0x55, 0x66, &j);                       // device NESN = 1 (what it expects after a join)
  L.dataPending = 1;
  header(&L, 0x5001, 0, h);
  CHECK((h[0] & 2) && (h[0] & 8), "first data payload: data bit, SN = peer NESN (1)");
  ll_on_rx(&L, 0x40 | 4, 0x55, 0x66, &j);                       // NESN still 1: not received
  CHECK(L.txInFlight && L.txAcks == 0, "same NESN: still in flight");
  header(&L, 0x5001, 0, h);
  CHECK((h[0] & 2) && (h[0] & 8), "resend keeps SN 1");
  ll_on_rx(&L, 0x40 | 0, 0x55, 0x66, &j);                       // NESN 0: acknowledged
  CHECK(!L.txInFlight && L.txAcks == 1, "NESN moved on: acknowledged");
  L.dataPending = 0;
  header(&L, 0x5001, 0, h);
  CHECK(!(h[0] & 2), "nothing pending: no data bit");
  L.dataPending = 1;
  header(&L, 0x5001, 0, h);
  CHECK((h[0] & 2) && !(h[0] & 8), "next payload takes SN 0 (peer NESN)");
  ll_on_rx(&L, 0x40 | 4, 0x55, 0x66, &j);
  CHECK(L.txAcks == 2, "second payload acknowledged");
  L.dataPending = 1; header(&L, 0x5001, 0, h);
  ll_lost(&L);
  CHECK(!L.txInFlight, "a lost link drops the payload in flight");
}

// 8. side-channel framing: CRC-8 (poly 0x31, init 0xFF) check value, escapes, round trip, bad CRC, resync
static void test_framing(void) {
  CHECK(ll_crc8((const uint8_t *)"123456789", 9) == 0xF7, "CRC-8/NRSC-5 check value 0xF7 (got %02X)",
        ll_crc8((const uint8_t *)"123456789", 9));
  const uint8_t msg[] = {0x11, 0x17, 0x00, 0x1B, 0xE4, 0xE8, 0xFF};
  uint8_t fr[2 * sizeof(msg) + 3];
  const unsigned n = ll_frame(msg, sizeof(msg), fr);
  CHECK(fr[n - 1] == 0x17, "frame ends with 0x17");
  int raw = 0;
  for (unsigned i = 0; i + 1 < n; i++) raw += fr[i] == 0x17;
  CHECK(raw == 0, "no unescaped 0x17 inside the frame");
  CHECK(fr[1] == 0x1B && fr[2] == 0xE8 && fr[4] == 0x1B && fr[5] == 0xE4, "0x17 -> 1B E8, 0x1B -> 1B E4");
  LLDeframer D; memset(&D, 0, sizeof(D));
  const uint8_t junk[] = {0x55, 0x17, 0x01, 0x02};   // garbage and a too-short frame before the real one
  for (unsigned i = 0; i < sizeof(junk); i++) ll_deframe(&D, junk[i]);
  int got = -1;
  for (unsigned i = 0; i < n; i++) { int r = ll_deframe(&D, fr[i]); if (r >= 0) got = r; }
  CHECK(got == -1 && D.bad == 1, "a frame glued to junk fails its CRC");
  got = -1;
  for (unsigned i = 0; i < n; i++) { int r = ll_deframe(&D, fr[i]); if (r >= 0) got = r; }
  CHECK(got == (int)sizeof(msg) && !memcmp(D.buf, msg, sizeof(msg)) && D.good == 1, "clean frame decodes to the message");
  uint8_t bad[sizeof(fr)]; memcpy(bad, fr, n); bad[0] ^= 0x01;
  got = -1;
  for (unsigned i = 0; i < n; i++) { int r = ll_deframe(&D, bad[i]); if (r >= 0) got = r; }
  CHECK(got == -1 && D.bad == 2, "a flipped bit is rejected");
  const uint8_t one[] = {0x10};
  const unsigned n1 = ll_frame(one, 1, fr);
  got = -1;
  for (unsigned i = 0; i < n1; i++) { int r = ll_deframe(&D, fr[i]); if (r >= 0) got = r; }
  CHECK(got == 1 && D.buf[0] == 0x10, "one-byte message round trip");
}

// pairing mode: 0xD with the pairing tag on frames with bit 1 clear (rotation otherwise), any join tag
static void test_pairing_mode(void) {
  LinkLogic L; uint8_t h[3]; int joined;
  ll_init(&L, LINK, 0xFFFFFFFFu, CHA, CHB);
  int seenD = 0;
  for (uint64_t n = 0x100; n < 0x300; n++) {
    header(&L, n, 0, h);
    const uint8_t t = h[0] >> 4, lo = n & 0x0F;
    CHECK(t != 0xD, "no 0xD beacons outside pairing mode (n=%llx)", (unsigned long long)n);
    (void)lo;
  }
  ll_init(&L, LINK, 0xFFFFFFFFu, CHA, CHB);
  L.pairing = 1;
  for (uint64_t n = 0x100; n < 0x300; n++) {
    header(&L, n, (uint8_t)(n & 1), h);
    const uint8_t t = h[0] >> 4, lo = n & 0x0F;
    const int special = lo == 3 || lo == 5 || lo == 8 || lo == 15 || (lo == 4 && (n & 0xF0) < 0x60);
    if (special) continue;
    if (!(n & 2)) { CHECK(t == 0xD && h[1] == 0xF0 && h[2] == 0xDE, "pairing: 0xD F0 DE expected at n=%llx (got %X)", (unsigned long long)n, t); seenD++; }
    else CHECK(t == 0x4 || t == 0x5 || t == 0x6 || t == 0x8, "pairing: rotation on frames with bit 1 set (n=%llx got %X)", (unsigned long long)n, t);
  }
  CHECK(seenD > 50, "pairing beacons are frequent (%d)", seenD);
  CHECK(ll_on_rx(&L, 0xB0, 0, 0x5A, &joined) == 0 && joined && L.slotState == 4, "pairing mode accepts any join tag");
  ll_init(&L, LINK, DEV, CHA, CHB);
  CHECK(ll_on_rx(&L, 0xB0, 0, 0x5A, &joined) == 0 && !joined && L.slotState == 1, "normal mode still needs the device's tag");
}

// header hooks: hdrTx is offered only odd frames that would carry a rotation beacon; hdrRx/hdrMiss see
// every connected header / miss
static int hookOffers, hookClaim, hookRx, hookMiss;
static uint64_t hookN;
static int hk_tx(void *c, uint8_t *t, uint8_t *a, uint8_t *b) {
  (void)c; hookOffers++;
  CHECK(hookN & 1, "hdrTx offered on an even frame (n=%llx)", (unsigned long long)hookN);
  const uint8_t lo = hookN & 0x0F;
  CHECK(lo != 3 && lo != 5 && lo != 15, "hdrTx offered on a fixed beacon frame (n=%llx)", (unsigned long long)hookN);
  if (!hookClaim) return 0;
  *t = 0x10; *a = 0xAA; *b = 0xBB; return 1;
}
static void hk_rx(void *c, uint8_t h0, uint8_t h1, uint8_t h2) { (void)c; (void)h0; (void)h1; (void)h2; hookRx++; }
static void hk_miss(void *c) { (void)c; hookMiss++; }
static void test_header_hooks(void) {
  LinkLogic L; uint8_t h[3]; int joined;
  ll_init(&L, LINK, DEV, CHA, CHB);
  L.hdrTx = hk_tx; L.hdrRx = hk_rx; L.hdrMiss = hk_miss;
  hookClaim = 0;
  for (uint64_t n = 0x200; n < 0x240; n++) { hookN = n; header(&L, n, 0, h); }
  CHECK(hookOffers > 0, "hdrTx gets offers");
  const int before = hookOffers;
  hookClaim = 1;
  int claimed = 0;
  for (uint64_t n = 0x241; n < 0x280; n += 2) {
    hookN = n; header(&L, n, 1, h);
    if ((h[0] >> 4) == 0x1) { claimed++; CHECK(h[1] == 0xAA && h[2] == 0xBB, "claimed header carries the hook's bytes"); }
  }
  CHECK(claimed > 0 && hookOffers > before, "a claiming hook replaces rotation beacons on odd frames");
  CHECK(ll_on_rx(&L, 0x40, 0, 0, &joined) == 0 && hookRx == 0, "no hdrRx before the device is connected");
  ll_on_rx(&L, 0xB0, 0, (uint8_t)(DEV >> 24), &joined);
  CHECK(hookRx == 1, "hdrRx sees the join packet once connected");
  ll_on_rx(&L, 0x21, 0x12, 0x34, &joined);
  CHECK(hookRx == 2, "hdrRx sees every good header");
  ll_on_miss(&L);
  CHECK(hookMiss == 1, "hdrMiss sees a miss");
}

static void test_bragi(void) {
  uint8_t m[8]; uint8_t cmd; uint32_t v;
  CHECK(ll_bragi_get(0x0F, m) == 4 && m[0] == 0x01 && m[1] == 0x08 && m[2] == 0x02 && m[3] == 0x0F, "GET battery request bytes");
  const uint8_t meas[] = {0x02, 0x00, 0x02, 0x00, 0x20, 0x03};   // measured on the mouse, GET 0x0F
  CHECK(ll_bragi_reply(meas, sizeof(meas), &cmd, &v) == 0 && cmd == 2 && v == 800, "measured battery reply: 800");
  const uint8_t full[] = {0x02, 0x00, 0x02, 0x00, 0xE8, 0x03};
  CHECK(ll_bragi_reply(full, sizeof(full), &cmd, &v) == 0 && cmd == 2 && v == 1000, "reply with trailing zeros cut: 1000");
  const uint8_t wide[] = {0x02, 0x00, 0x02, 0x00, 0x78, 0x56, 0x34, 0x12};
  CHECK(ll_bragi_reply(wide, sizeof(wide), &cmd, &v) == 0 && v == 0x12345678u, "four-byte value read whole");
  const uint8_t alt[] = {0x0F, 0x00, 0x02, 0x00, 0x01};
  CHECK(ll_bragi_reply(alt, sizeof(alt), &cmd, &v) == 0 && v == 1, "type 0x0F reply accepted");
  const uint8_t zero[] = {0x02, 0x00, 0x02};
  CHECK(ll_bragi_reply(zero, sizeof(zero), &cmd, &v) == 0 && v == 0, "reply cut down to the command: status 0, value 0");
  const uint8_t err[] = {0x02, 0x00, 0x02, 0x05};
  CHECK(ll_bragi_reply(err, sizeof(err), &cmd, &v) == 5, "error status passed through");
  const uint8_t four[] = {0x02, 0x00, 0x02, 0x00, 0x02};
  CHECK(ll_bragi_reply(four, sizeof(four), &cmd, &v) == 0 && v == 2, "charging state 2");
  const uint8_t notbragi[] = {0x10, 0x04};
  CHECK(ll_bragi_reply(notbragi, sizeof(notbragi), &cmd, &v) == -1, "other message types are not bragi replies");
  const uint8_t type0[] = {0x00, 0x00, 0x02, 0x00, 0x20, 0x03};
  CHECK(ll_bragi_reply(type0, sizeof(type0), &cmd, &v) == -1, "type 0x00 is not a bragi reply");
  const uint8_t otherdev[] = {0x02, 0x01, 0x02, 0x00};
  CHECK(ll_bragi_reply(otherdev, sizeof(otherdev), &cmd, &v) == -1, "replies for another device index rejected");
}

static void test_record(void) {
  uint8_t key[16], r[LL_REC_LEN], old[LL_REC_LEN];
  for (int i = 0; i < 16; i++) key[i] = (uint8_t)(0xA0 + i);
  ll_rec_build(r, NULL, LINK, DEV, key, 1, NULL, 0);
  CHECK(ll_get32(r) == 1 && r[4] == 5 && r[5] == 6 && r[6] == 0x7E, "factory header: valid flag and version field");
  CHECK(ll_get32(r + 8) == 0 && r[0x0C] == 1 && ll_get32(r + 0x0D) == LINK && ll_get32(r + 0x11) == DEV, "mode, paired flag, IDs");
  int ff = 1; for (int i = 0x15; i < 0x1D; i++) ff &= r[i] == 0xFF;
  CHECK(ff && r[0x1D] == 1 && !memcmp(r + 0x1E, key, 16), "multipoint slots unused, key valid, key");
  CHECK(r[0x2E] == 4 && r[0x37] == 3 && r[0x38] == 0x21 && r[0x3A] == 0, "factory device list is empty");
  int z = 1; for (int i = 0x53; i < LL_REC_LEN; i++) z &= r[i] == 0;
  CHECK(z, "tail zero, check value at 0x7D stored as 0 like the original");
  const uint8_t dev[24] = {0x1C, 0x1B, 0, 0, 0x5E, 0x1B, 2, 16, 'S','E','R','I','A','L','0','1','2','3','4','5','6','7','8','9'};
  memcpy(old, r, LL_REC_LEN);
  old[0x2F] = 0x77;                                   // a field this code does not know survives
  ll_rec_build(r, old, LINK, DEV ^ 1, key, 1, dev, 24);
  CHECK(r[0x2F] == 0x77, "unknown fields kept from the old record");
  CHECK(r[0x37] == 27 && r[0x38] == 0x21 && r[0x39] == 0 && r[0x3A] == 1 && !memcmp(r + 0x3B, dev, 24), "device list with the identity block");
  CHECK(r[0x3F] == 0x5E && r[0x40] == 0x1B && r[0x42] == 16 && r[0x43] == 'S', "PID at 0x3F, serial at 0x43 as in a real record");
  CHECK(ll_get32(r + 0x11) == (DEV ^ 1), "device ID replaced");
  const uint8_t badLen[24] = {0x1C, 0x1B, 0, 0, 0x5E, 0x1B, 2, 15};
  memcpy(old, r, LL_REC_LEN);
  ll_rec_build(r, old, LINK, DEV, key, 1, badLen, 24);
  CHECK(!memcmp(r + 0x37, old + 0x37, 0x53 - 0x37), "an identity block whose length byte disagrees is not stored");
  ll_rec_build(r, old, LINK, DEV, key, 0, NULL, 0);
  CHECK(r[0x0C] == 0 && ll_get32(r + 0x11) == 0xFFFFFFFFu && r[0x37] == 3 && r[0x3A] == 0 && r[0x43] == 0, "unpaired: no device, empty list");
  CHECK(ll_get32(r + 0x0D) == LINK, "unpaired keeps the receiver's link ID");
}

int main(void) {
  test_fixed_beacons();
  test_rotation();
  test_lock_window();
  test_counter_learning();
  test_join_ack();
  test_tx_arq();
  test_framing();
  test_parse();
  test_pairing_mode();
  test_header_hooks();
  test_bragi();
  test_record();
  if (failures) { printf("LINK LOGIC TESTS FAILED: %d of %d checks\n", failures, checks); return 1; }
  printf("LINK LOGIC TESTS PASSED (%d checks)\n", checks);
  return 0;
}
