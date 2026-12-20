/* Brute-force the CRC of captured packets.
 * Input (stdin): one packet per line, a string of '0'/'1' (on-air order), optional trailing fields.
 * For every message start S, CRC position E, CRC width W (8/16), bit order of the CRC field and every
 * polynomial, test whether crc0(m_i ^ m_0) == crc_i ^ crc_0 for all packets (init/xorout cancel out).
 * Survivors are printed with the init that makes xorout = 0 and the xorout for init = all-ones.
 * Build: gcc -O2 -o crcsearch crcsearch.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define MAXP 256
#define MAXB 256
static uint8_t pk[MAXP][MAXB];
static int np = 0, nbits = 0;

static uint32_t crcbits(const uint8_t *b, int s, int e, uint32_t poly, uint32_t init, int w) {
  uint32_t top = 1u << (w - 1), mask = (w == 32) ? 0xFFFFFFFFu : ((1u << w) - 1);
  uint32_t c = init;
  for (int i = s; i < e; i++) {
    c ^= (uint32_t)b[i] << (w - 1);
    c = (c & top) ? ((c << 1) ^ poly) : (c << 1);
    c &= mask;
  }
  return c;
}

static uint32_t field(const uint8_t *b, int pos, int w, int reflect) {
  uint32_t v = 0;
  for (int k = 0; k < w; k++) v = (v << 1) | b[pos + (reflect ? (w - 1 - k) : k)];
  return v;
}

int main(int argc, char **argv) {
  char line[4096];
  while (fgets(line, sizeof line, stdin) && np < MAXP) {
    int n = 0;
    for (char *p = line; *p == '0' || *p == '1'; p++) pk[np][n++] = (uint8_t)(*p - '0');
    if (n < 16) continue;
    if (!nbits || n < nbits) nbits = n;
    np++;
  }
  fprintf(stderr, "%d packets, %d bits each\n", np, nbits);
  if (np < 3) return 1;

  int found = 0;
  for (int w = 8; w <= 16; w += 8) {
    uint32_t maxpoly = (1u << w);
    for (int e = 24; e + w <= nbits; e++) {
      for (int s = 0; s + 8 <= e; s++) {
        for (int refl = 0; refl < 2; refl++) {
          uint32_t o0 = field(pk[0], e, w, refl);
          for (uint32_t poly = 1; poly < maxpoly; poly += 2) {   /* real CRC polys have the +1 term */
            int ok = 1;
            for (int i = 1; i < np && ok; i++) {
              uint8_t d[MAXB];
              for (int k = s; k < e; k++) d[k] = pk[i][k] ^ pk[0][k];
              uint32_t lhs = crcbits(d, s, e, poly, 0, w);
              uint32_t rhs = field(pk[i], e, w, refl) ^ o0;
              if (lhs != rhs) ok = 0;
            }
            if (!ok) continue;
            /* init with xorout = 0: brute force */
            uint32_t mask = (1u << w) - 1, init0 = 0xFFFFFFFF;
            for (uint32_t init = 0; init <= mask; init++)
              if (crcbits(pk[0], s, e, poly, init, w) == o0) { init0 = init; break; }
            uint32_t xo = crcbits(pk[0], s, e, poly, mask, w) ^ o0;
            printf("CRC%d poly=0x%0*X msg=[%d,%d) crc@%d %s  init(xorout=0)=%s0x%0*X  xorout(init=ones)=0x%0*X\n",
                   w, w / 4, poly, s, e, e, refl ? "crc-reflected" : "crc-msb-first",
                   init0 == 0xFFFFFFFF ? "none " : "", w / 4, init0 & mask, w / 4, xo);
            if (++found > 200) { printf("too many hits\n"); return 0; }
          }
        }
      }
    }
  }
  if (!found) printf("no CRC8/CRC16 fits\n");
  return 0;
}
