// G5: the Harpoon is connected wirelessly through the rebuilt receiver:
//  - right now the mouse's own USB device (1B1C:1B5E) is NOT present (cable unplugged),
//  - right now a Corsair SLIPSTREAM receiver IS present,
//  - since the flash, iCUE logged the receiver reporting >= 1 connected subdevice and the Harpoon's
//    connection state changing to Wireless, with no later transition out of Wireless.
import { execFileSync } from 'node:child_process';
import { linesSinceFlash } from './icue-log.mjs';

const fail = (m) => { console.error('G5 FAIL: ' + m); process.exit(1); };
const ps = `Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -match '^USB\\\\VID_1B1C&PID_[0-9A-F]{4}\\\\' } | ForEach-Object { "$($_.InstanceId)|$((Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_BusReportedDeviceDesc -ErrorAction SilentlyContinue).Data)" }`;
const usb = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { encoding: 'utf8' })
  .split(/\r?\n/).filter(Boolean);
if (usb.some((l) => /PID_1B5E/i.test(l))) fail('the mouse is on its USB cable (1B1C:1B5E present) - unplug it');
if (!usb.some((l) => /SLIPSTREAM/i.test(l))) fail('no SLIPSTREAM receiver present');

const { flashIso, lines } = linesSinceFlash();
let toWireless = -1, leftWireless = -1, subdev = -1;
lines.forEach((l, i) => {
  const m = l.text.match(/connection_controller: "HARPOON RGB WIRELESS" (\w+) -> (\w+)/);
  if (m && m[2] === 'Wireless') toWireless = i;
  if (m && m[1] === 'Wireless' && m[2] !== 'Wireless') leftWireless = i;
  if (/SLIPSTREAM WIRELESS DONGLE connected subdevices:\s*[1-9]/.test(l.text)) subdev = i;
});
if (toWireless < 0) fail(`no "HARPOON RGB WIRELESS ... -> Wireless" transition since ${flashIso}`);
if (leftWireless > toWireless) fail(`Harpoon left Wireless at ${lines[leftWireless].t}: ${lines[leftWireless].text}`);
if (subdev < 0) fail('the receiver never reported a connected subdevice');
console.log(`${lines[subdev].t} ${lines[subdev].text}`);
console.log(`${lines[toWireless].t} ${lines[toWireless].text}`);
console.log('G5 HARPOON CONNECTED THROUGH RECEIVER');
