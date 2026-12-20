// Shared helper: iCUE log lines written after the receiver flash (time stored in logs/flash_time.txt).
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

export function linesSinceFlash() {
  const flashIso = readFileSync('logs/flash_time.txt', 'utf8').trim();      // e.g. 2026-12-20 23:20:05
  const flashT = new Date(flashIso.replace(' ', 'T'));
  if (isNaN(flashT)) throw new Error(`bad logs/flash_time.txt: ${flashIso}`);
  const dir = 'C:/ProgramData/Corsair/Logs/CUE5';
  // Do not filter files by mtime: Windows does not refresh it while iCUE keeps the log open.
  // Take the newest few files (names start with their creation time) and filter lines by timestamp.
  const files = readdirSync(dir).filter((f) => f.endsWith('.log')).sort().slice(-4).map((f) => join(dir, f));
  const out = [];
  for (const f of files) {
    for (const line of readFileSync(f, 'utf8').split(/\r?\n/)) {
      const m = line.match(/^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\.\d+ \w (.*)$/);
      if (m && new Date(m[1].replace(' ', 'T')) >= flashT) out.push({ t: m[1], text: m[2] });
    }
  }
  return { flashIso, lines: out };
}
