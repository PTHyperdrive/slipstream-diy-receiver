// R9: the open receiver writes flash only to store the pairing record, and only like this:
//   1. every flash-writing construct sits in receiver/record_store.h (nowhere else under receiver/, the
//      private pairing module and bundled libraries included);
//   2. record_store.h refuses every page except 0xDD000 and 0xDE000, and erases/programs only that page;
//   3. the record is written only from unpair() and the pairing module's save step, never on the boot path
//      (setup()), so flashing this firmware changes nothing until the user pairs or unpairs.
// Built-in positive controls prove each check fires on a bad sample before the real files are judged.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const PATTERNS = [
  /\bNRF_NVMC\b/, /\bNVMC->/, /\bnrf_nvmc_/, /\bsd_flash_(write|page_erase)\b/, /\bflash_nrf5x_/,
  /\bInternalFS\b/, /\bLittleFS\b/, /\bnrf_fstorage_/, /\bfds_record_/, /\bErasePage\b/,
];
const CONTROLS = [
  'NRF_NVMC->CONFIG = 1;', 'NVMC->ERASEPAGE = a;', 'nrf_nvmc_write_word(a, b);', 'sd_flash_write(p, q, 1);',
  'sd_flash_page_erase(9);', 'flash_nrf5x_write(a, b, c);', 'InternalFS.begin();', 'LittleFS fs;',
  'nrf_fstorage_write(&x);', 'fds_record_write(&r);', 'ErasePage(3);',
];
const hits = (text) => PATTERNS.filter((re) => re.test(text)).map(String);
const stripComments = (t) => t.replace(/\/\*[\s\S]*?\*\//g, '').split(/\r?\n/).map((l) => l.replace(/\/\/.*$/, ''));

// check 2: the store's guard and targets
function storeProblems(text) {
  const p = [];
  const code = stripComments(text).join('\n');
  if (!/REC_PAGE_PRIMARY\s*=\s*0x000DD000\b/.test(code)) p.push('primary page constant is not 0x000DD000');
  if (!/REC_PAGE_COPY\s*=\s*0x000DE000\b/.test(code)) p.push('copy page constant is not 0x000DE000');
  const fn = code.match(/rec_write_page\s*\(\s*uint32_t\s+page[^)]*\)\s*\{([\s\S]*?)\n\}/);
  if (!fn) { p.push('rec_write_page(uint32_t page, ...) not found'); return p; }
  const body = fn[1];
  const guard = body.search(/if\s*\(\s*page\s*!=\s*REC_PAGE_PRIMARY\s*&&\s*page\s*!=\s*REC_PAGE_COPY\s*\)\s*return\s+false\s*;/);
  if (guard < 0) p.push('page guard missing');
  const firstNvmc = body.search(/NRF_NVMC/);
  if (guard >= 0 && firstNvmc >= 0 && firstNvmc < guard) p.push('NVMC used before the guard');
  for (const m of body.matchAll(/ERASEPAGE\s*=\s*([^;]+);/g)) if (m[1].trim() !== 'page') p.push(`erases ${m[1].trim()}`);
  for (const m of body.matchAll(/\*\s*\(\s*volatile\s+uint32_t\s*\*\s*\)\s*\(([^)]*)\)\s*=/g)) if (!/^\s*page\s*\+\s*i\s*$/.test(m[1])) p.push(`programs ${m[1].trim()}`);
  const outside = code.replace(fn[0], '');
  if (/ERASEPAGE|volatile\s+uint32_t\s*\*\s*\)/.test(outside)) p.push('flash access outside rec_write_page');
  return p;
}

// check 3: who calls the store
const ALLOWED_CALLERS = { rec_store: new Set(['unpair', 'pairing_tick']), rec_write_page: new Set(['rec_store']) };
function callerProblems(fileName, text) {
  const p = [];
  const lines = stripComments(text);
  let fn = null, depth = 0;
  lines.forEach((line, i) => {
    const def = depth === 0 && line.match(/^\s*(?:static\s+)?(?:inline\s+)?[\w:<>]+[\s*&]+(\w+)\s*\([^;]*$/);
    if (def) fn = def[1];
    for (const c of line) { if (c === '{') depth++; else if (c === '}') { depth--; if (depth === 0) fn = null; } }
    for (const m of line.matchAll(/\b(rec_store|rec_write_page)\s*\(/g)) {
      if (/static\s+bool\s+rec_(store|write_page)\s*\(/.test(line)) continue;   // the definition itself
      if (!ALLOWED_CALLERS[m[1]].has(fn)) p.push(`${fileName}:${i + 1} ${m[1]} called from ${fn ?? 'file scope'}`);
    }
    if (fn === 'setup' && /\b(rec_store|rec_write_page|unpair|pairing_start)\s*\(/.test(line)) p.push(`${fileName}:${i + 1} reached from setup()`);
  });
  return p;
}

// positive controls
const covered = new Set(CONTROLS.flatMap(hits));
const missed = CONTROLS.filter((c) => hits(c).length === 0);
const goodStore = 'static const uint32_t REC_PAGE_PRIMARY = 0x000DD000;\nstatic const uint32_t REC_PAGE_COPY = 0x000DE000;\n' +
  'static bool rec_write_page(uint32_t page, const uint8_t *rec) {\n  if (page != REC_PAGE_PRIMARY && page != REC_PAGE_COPY) return false;\n' +
  '  NRF_NVMC->ERASEPAGE = page;\n  *(volatile uint32_t *)(page + i) = w;\n}\n';
const storeControls = [
  goodStore.replace(/  if \(page[^\n]*\n/, ''),                               // no guard
  goodStore.replace('ERASEPAGE = page', 'ERASEPAGE = 0xE0000'),                // erases another page
  goodStore.replace('(page + i)', '(0xFF000 + i)'),                           // programs another page
  goodStore.replace('0x000DE000', '0x000DF000'),                              // copy constant moved
];
const callerControls = [
  'void setup() {\n  rec_store(r);\n}\n',
  'static void unpair() {\n  rec_write_page(0xDD000, r);\n}\n',
  'static void helper() {\n  rec_store(r);\n}\n',
  'void setup() {\n  unpair();\n}\n',
];
const storeBroken = storeProblems(goodStore).length !== 0 || storeControls.some((t) => storeProblems(t).length === 0);
const callerBroken = callerProblems('x', 'static void unpair() {\n  rec_store(r);\n}\n').length !== 0 ||
  callerControls.some((t) => callerProblems('x', t).length === 0);
if (missed.length || covered.size !== PATTERNS.length || storeBroken || callerBroken) {
  console.log(`R9 SCANNER BROKEN: patterns missed ${JSON.stringify(missed)} covered ${covered.size}/${PATTERNS.length}; store checks ${storeBroken ? 'BROKEN' : 'ok'}; caller checks ${callerBroken ? 'BROKEN' : 'ok'}`);
  process.exit(1);
}

// the real files
const walk = (d) => readdirSync(d).flatMap((f) => { const p = join(d, f); return statSync(p).isDirectory() ? walk(p) : [p]; });
const files = walk('receiver').filter((f) => /\.(ino|h|c|cpp)$/.test(f));
if (!files.length) { console.log('R9 NOTHING SCANNED'); process.exit(1); }
const problems = [];
for (const f of files) {
  const rel = relative('receiver', f).replace(/\\/g, '/');
  const text = readFileSync(f, 'utf8');
  if (rel !== 'record_store.h') stripComments(text).forEach((line, i) => { for (const h of hits(line)) problems.push(`${rel}:${i + 1} flash construct ${h}`); });
  else for (const s of storeProblems(text)) problems.push(`record_store.h: ${s}`);
  if (/\.(ino|h)$/.test(rel) && !rel.startsWith('src/')) problems.push(...callerProblems(rel, text));
}
if (!files.some((f) => f.endsWith('record_store.h'))) problems.push('record_store.h missing');
console.log(`scanned ${files.length} files under receiver/; scanner controls ${CONTROLS.length} patterns, ${storeControls.length} store, ${callerControls.length} caller`);
if (problems.length) { console.log('problems:\n  ' + problems.join('\n  ')); console.log('R9 FLASH WRITES NOT CONFINED'); process.exit(1); }
console.log('R9 FLASH WRITES CONFINED');
