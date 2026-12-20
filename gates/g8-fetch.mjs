// G8: a fresh run of tools/fetch_firmware.py (into an empty temp dir) reproduces the verified receiver
// image byte for byte. Python interpreter: $PYTHON or "python".
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const dir = mkdtempSync(join(tmpdir(), 'harpoonrx-fetch-'));
try {
  const out = execFileSync(process.env.PYTHON || 'python', ['tools/fetch_firmware.py', '--out', dir], { encoding: 'utf8' });
  if (!out.includes('FIRMWARE FETCHED AND VERIFIED')) throw new Error('fetch script did not verify:\n' + out);
  const img = readFileSync(join(dir, 'dongle_5.6.126', 'Cerebro_Dongle_App_v5.6.126.bin'));
  const want = 'GENPb5NKN4KLxIE3c536VcJc09q0ZI8lv1Ufe4Rz1yjFTz/WSE4VktQurHvnpXx3A5XdHwJebesTtK7JB+0uZg==';
  if (createHash('sha512').update(img).digest('base64') !== want) throw new Error('fetched image hash differs');
  console.log(`fetched ${img.length} bytes into a fresh directory`);
  console.log('G8 FETCH REPRODUCIBLE');
} catch (e) {
  console.error('G8 FAIL: ' + e.message);
  process.exitCode = 1;
} finally {
  rmSync(dir, { recursive: true, force: true });
}
