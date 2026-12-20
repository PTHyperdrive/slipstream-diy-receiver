// G3: the dongle is running Corsair's receiver application: Windows currently has a present USB
// device with Corsair's VID whose bus-reported name contains "SLIPSTREAM", and no Nordic DFU
// (1915:521F) or HarpoonRx sniffer (239A:80DA) instance is present.
import { execFileSync } from 'node:child_process';

const ps = `
$ErrorActionPreference = 'SilentlyContinue'
Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -match '^USB\\\\VID_(1B1C|1915|239A)&PID_[0-9A-F]{4}\\\\' } | ForEach-Object {
  $d = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_BusReportedDeviceDesc).Data
  "$($_.InstanceId)|$d"
}`;
const out = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { encoding: 'utf8' });
const rows = out.split(/\r?\n/).filter(Boolean).map((l) => { const [id, desc = ''] = l.split('|'); return { id, desc }; });
const fail = (m) => { console.error('G3 FAIL: ' + m + '\n' + rows.map((r) => `  ${r.id} "${r.desc}"`).join('\n')); process.exit(1); };

const rx = rows.filter((r) => /^USB\\VID_1B1C&PID_/i.test(r.id) && /SLIPSTREAM/i.test(r.desc));
if (!rx.length) fail('no present Corsair SLIPSTREAM receiver');
if (rows.some((r) => /VID_1915&PID_521F/i.test(r.id))) fail('dongle is still in Nordic DFU mode');
if (rows.some((r) => /VID_239A&PID_80DA/i.test(r.id))) fail('HarpoonRx sniffer firmware is still running');
const pid = rx[0].id.match(/PID_([0-9A-F]{4})/i)[1];
console.log(`receiver ${rx[0].id} "${rx[0].desc}"`);
console.log(`G3 RECEIVER ENUMERATED pid=${pid}`);
