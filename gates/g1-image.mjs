// G1: Corsair's Slipstream receiver package and the extracted application image are byte-exact
// copies of what Corsair publishes (SHA-512 from the server index and from the package's own JSON).
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const dir = 'corsair/fw';
const fail = (m) => { console.error('G1 FAIL: ' + m); process.exit(1); };
const sha512 = (buf) => createHash('sha512').update(buf).digest('base64');

const index = JSON.parse(readFileSync(`${dir}/index_1b1c_1ba6.json`, 'utf8'));
const pkg = index.packages?.['slipstream-wireless-dongle'];
if (!pkg) fail('index has no slipstream-wireless-dongle package');
const zip = readFileSync(`${dir}/${pkg.source}`);
if (sha512(zip) !== pkg.integrity.replace(/^sha512-/, '')) fail(`zip hash mismatch for ${pkg.source}`);

const inner = JSON.parse(readFileSync(`${dir}/dongle_5.6.126/Cerebro_Dongle_App_v5.6.126.json`, 'utf8'));
const fw = inner.firmware;
if (fw?.['device-id']?.vid !== '1b1c' || fw?.['device-id']?.pid !== '1ba6') fail('inner manifest is not for 1b1c:1ba6');
const bin = readFileSync(`${dir}/dongle_5.6.126/${fw.source}`);
if (sha512(bin) !== fw.integrity.replace(/^sha512-/, '')) fail(`image hash mismatch for ${fw.source}`);
if (fw.provides?.application !== pkg.provides?.application) fail('version mismatch between index and package');

console.log(`zip ${pkg.source} ${zip.length} B, image ${fw.source} ${bin.length} B, app ${fw.provides.application}`);
console.log('G1 IMAGE INTEGRITY OK');
