// G9: everything that `git add -A` would publish is free of Corsair firmware/derived dumps and of
// private identifiers.
//  - candidate set = tracked files + untracked files that .gitignore does not exclude
//  - fail on: a file whose SHA-256 equals any file under corsair/ (local Corsair downloads/dumps),
//    Cortex-M images (SP 0x20040000 at offset 0 and > 32 KiB), zip/pcap containers, Corsair-only
//    extensions (.bin .zip .pcap .pcapng .dis .rcc .cuebmf .qml), Corsair's build path string, and
//    any line from logs/private_identifiers.txt (an ignored, local list: serials, e-mail, paths).
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

const git = (args) => execFileSync('git', args, { encoding: 'utf8' });
const files = git(['ls-files', '-co', '--exclude-standard', '-z']).split('\0').filter(Boolean);
if (!files.length) { console.error('G9 FAIL: nothing to scan (not a git work tree?)'); process.exit(1); }

const sha = (b) => createHash('sha256').update(b).digest('hex');
const corsairHashes = new Set();
(function walk(d) {
  if (!existsSync(d)) return;
  for (const e of readdirSync(d)) {
    const p = join(d, e);
    if (statSync(p).isDirectory()) walk(p); else corsairHashes.add(sha(readFileSync(p)));
  }
})('corsair');

const priv = existsSync('logs/private_identifiers.txt')
  ? readFileSync('logs/private_identifiers.txt', 'utf8').split(/\r?\n/).map((s) => s.trim()).filter((s) => s && !s.startsWith('#'))
  : [];
// Corsair's build path (appears in their binaries); assembled at runtime so this file does not match itself
const corsairBuildPath = ['', 'home', 'jenkins', 'workspace', 'Develop' + 'ex'].join('/');
const banned = [corsairBuildPath, ...priv];
const badExt = /\.(bin|zip|pcap|pcapng|dis|rcc|cuebmf|qml)$/i;

const problems = [];
for (const f of files) {
  const b = readFileSync(f);
  if (badExt.test(f)) problems.push(`${f}: forbidden file type`);
  if (corsairHashes.has(sha(b))) problems.push(`${f}: identical to a file under corsair/`);
  if (b.length > 32768 && b.length >= 8 && b.readUInt32LE(0) === 0x20040000) problems.push(`${f}: looks like a Cortex-M firmware image`);
  if (b.subarray(0, 4).equals(Buffer.from('PK\x03\x04', 'latin1')) || b.readUInt32LE(0) === 0xA1B2C3D4) problems.push(`${f}: archive/capture container`);
  const text = b.toString('latin1').toLowerCase();
  for (const s of banned) if (text.includes(s.toLowerCase())) problems.push(`${f}: contains a banned string (${s === banned[0] ? s : 'private identifier #' + (priv.indexOf(s) + 1)})`);
}
if (!priv.length) problems.push('logs/private_identifiers.txt missing or empty - refusing to certify privacy');
if (problems.length) { console.error('G9 FAIL:\n  ' + problems.join('\n  ')); process.exit(1); }
console.log(`${files.length} files scanned, ${corsairHashes.size} Corsair hashes, ${priv.length} private identifiers`);
console.log('PUBLISH SCAN CLEAN');
