// The only flash-writing code of the open receiver: it stores the pairing record (layout: ll_rec_build in
// link_logic.h) in the two pages the original firmware uses for it, copy first (0xDE000) and then the
// primary (0xDD000), like the original. It refuses any other address, so the bootloader, the application
// and the FDS page at 0xDF000 are never touched. Called only after an explicit pair or unpair, with the
// link stopped (a page erase stalls the CPU for up to 85 ms).
#pragma once
#include <Arduino.h>
#include "link_logic.h"

static const uint32_t REC_PAGE_PRIMARY = 0x000DD000;
static const uint32_t REC_PAGE_COPY    = 0x000DE000;

static inline void rec_nvmc_wait() { while (NRF_NVMC->READY == NVMC_READY_READY_Busy) {} }

// Erase one record page and write the record into it; true if it reads back identical.
static bool rec_write_page(uint32_t page, const uint8_t *rec) {
  if (page != REC_PAGE_PRIMARY && page != REC_PAGE_COPY) return false;   // nothing else, ever
  NRF_NVMC->CONFIG = NVMC_CONFIG_WEN_Een << NVMC_CONFIG_WEN_Pos;
  rec_nvmc_wait();
  NRF_NVMC->ERASEPAGE = page;
  rec_nvmc_wait();
  NRF_NVMC->CONFIG = NVMC_CONFIG_WEN_Wen << NVMC_CONFIG_WEN_Pos;
  rec_nvmc_wait();
  for (uint32_t i = 0; i < LL_REC_LEN; i += 4) {
    uint32_t w;
    memcpy(&w, rec + i, 4);
    *(volatile uint32_t *)(page + i) = w;
    rec_nvmc_wait();
  }
  NRF_NVMC->CONFIG = NVMC_CONFIG_WEN_Ren << NVMC_CONFIG_WEN_Pos;
  rec_nvmc_wait();
  return memcmp((const void *)page, rec, LL_REC_LEN) == 0;
}

static bool rec_store(const uint8_t *rec) {
  const bool copyOk = rec_write_page(REC_PAGE_COPY, rec);
  const bool primOk = rec_write_page(REC_PAGE_PRIMARY, rec);
  return copyOk && primOk;
}
