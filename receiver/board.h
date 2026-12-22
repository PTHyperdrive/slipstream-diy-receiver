// Board support: status LED(s) and the button. Pick the board here or with -DHRX_BOARD=<n>.
//   1 = Nordic nRF52840 Dongle (PCA10059): LED1 green P0.06, LED2 red P0.08 / green P1.09 / blue P0.12, all
//       active low; SW1 on P1.06 to ground.
//   2 = Pro Micro nRF52840 (nice!nano-style, e.g. SuperMini) with the Nordic open bootloader: one blue LED on
//       P0.15, active high (the red LED is the charger's own). No user button on the board: wire one from pin
//       D9 (P1.06) to GND if you want it. No other pin is touched, so D0/D1 and the rest stay free.
// The LED shows one of the states below; on a one-LED board each state is a blink pattern.
#pragma once
#include <Arduino.h>

#ifndef HRX_BOARD
#define HRX_BOARD 2
#endif

enum LedState : uint8_t {
  LS_OFF,           // LEDs switched off with a short press
  LS_UNPAIRED,      // no usable pairing record
  LS_SEARCHING,     // link running, device not connected
  LS_POOR,          // connected, under 90 % good exchanges
  LS_OK,            // connected
  LS_PAIRING,       // pairing in progress
  LS_HOLD_RESTART,  // button held 3 s: release restarts the link
  LS_HOLD_PAIR,     // button held 8 s: release starts pairing
};

static inline void boardPinOut(NRF_GPIO_Type *port, uint8_t pin, bool level) {
  if (level) port->OUTSET = 1UL << pin; else port->OUTCLR = 1UL << pin;
  port->PIN_CNF[pin] = (GPIO_PIN_CNF_DIR_Output << GPIO_PIN_CNF_DIR_Pos) | (GPIO_PIN_CNF_INPUT_Disconnect << GPIO_PIN_CNF_INPUT_Pos);
}
static inline void boardButtonInit() {   // P1.06 to ground on both boards, internal pull-up
  NRF_P1->PIN_CNF[6] = (GPIO_PIN_CNF_DIR_Input << GPIO_PIN_CNF_DIR_Pos) | (GPIO_PIN_CNF_INPUT_Connect << GPIO_PIN_CNF_INPUT_Pos) |
                       (GPIO_PIN_CNF_PULL_Pullup << GPIO_PIN_CNF_PULL_Pos);
}
static inline bool boardButtonDown() { return !(NRF_P1->IN & (1UL << 6)); }

#if HRX_BOARD == 1
#define HRX_BOARD_NAME "PCA10059"
static inline void boardLed(NRF_GPIO_Type *port, uint8_t pin, bool on) { if (on) port->OUTCLR = 1UL << pin; else port->OUTSET = 1UL << pin; }
static inline void boardInit() {
  boardPinOut(NRF_P0, 6, true); boardPinOut(NRF_P0, 8, true); boardPinOut(NRF_P1, 9, true); boardPinOut(NRF_P0, 12, true);
  boardButtonInit();
}
static inline void boardRgb(bool r, bool g, bool b) { boardLed(NRF_P0, 8, r); boardLed(NRF_P1, 9, g); boardLed(NRF_P0, 12, b); }
// Shows the state; returns its name for the status line. activity = the mouse moved in the last 30 ms.
static inline const char *boardShow(LedState s, uint32_t now, bool activity) {
  const char *n;
  switch (s) {
    case LS_HOLD_PAIR:    n = "magenta";       boardRgb(true, false, true); break;
    case LS_HOLD_RESTART: n = "blue";          boardRgb(false, false, true); break;
    case LS_PAIRING:      { n = "magenta-blink"; const bool on = (now / 250) & 1; boardRgb(on, false, on); break; }
    case LS_OFF:          n = "off";           boardRgb(false, false, false); break;
    case LS_UNPAIRED:     n = "red-blink";     boardRgb((now / 500) & 1, false, false); break;
    case LS_SEARCHING:    n = "red";           boardRgb(true, false, false); break;
    case LS_POOR:         n = "yellow";        boardRgb(true, true, false); break;
    default:              n = "green";         boardRgb(false, true, false); break;
  }
  boardLed(NRF_P0, 6, s != LS_OFF && activity);
  return n;
}
#elif HRX_BOARD == 2
#define HRX_BOARD_NAME "ProMicro"
static inline void boardInit() { boardPinOut(NRF_P0, 15, false); boardButtonInit(); }
static inline const char *boardShow(LedState s, uint32_t now, bool activity) {
  const char *n; bool on;
  const uint32_t t = now % 1500;
  switch (s) {
    case LS_HOLD_PAIR:    n = "blink-8Hz";     on = (now / 62) & 1; break;
    case LS_HOLD_RESTART: n = "blink-2Hz";     on = (now / 250) & 1; break;
    case LS_PAIRING:      n = "blink-4Hz";     on = (now / 125) & 1; break;
    case LS_OFF:          n = "off";           on = false; break;
    case LS_UNPAIRED:     n = "double-blink";  on = t < 100 || (t >= 250 && t < 350); break;
    case LS_SEARCHING:    n = "slow-blink";    on = (now / 500) & 1; break;
    case LS_POOR:         n = "on-dipping";    on = (now % 1000) >= 150; break;
    default:              n = "on";            on = !activity; break;   // flickers off while the mouse moves
  }
  if (on) NRF_P0->OUTSET = 1UL << 15; else NRF_P0->OUTCLR = 1UL << 15;
  return n;
}
#else
#error "HRX_BOARD must be 1 (PCA10059) or 2 (Pro Micro nRF52840)"
#endif
