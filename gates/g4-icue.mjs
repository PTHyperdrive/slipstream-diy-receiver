// G4: iCUE, after the flash, inserted a SLIPSTREAM receiver device (vid 1b1c) into its device set.
import { linesSinceFlash } from './icue-log.mjs';

const { flashIso, lines } = linesSinceFlash();
const hit = lines.find((l) => /cue\.devices\.set: .*SLIPSTREAM.*\(vid=1b1c, pid=[0-9a-f]{4}\) inserted/i.test(l.text));
if (!hit) {
  console.error(`G4 FAIL: no SLIPSTREAM insertion in iCUE logs since ${flashIso} (${lines.length} lines scanned)`);
  process.exit(1);
}
console.log(`${hit.t} ${hit.text}`);
console.log('G4 ICUE SEES RECEIVER');
