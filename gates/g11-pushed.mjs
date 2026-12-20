// G11: the GitHub repository behind `origin` is public, its default branch HEAD equals the local HEAD,
// and its tree contains no firmware/capture/container files.
import { execFileSync } from 'node:child_process';

const run = (cmd, args) => execFileSync(cmd, args, { encoding: 'utf8' }).trim();
const fail = (m) => { console.error('G11 FAIL: ' + m); process.exit(1); };

const url = run('git', ['remote', 'get-url', 'origin']);
const m = url.match(/github\.com[:/]([^/]+)\/([^/.]+)(\.git)?$/);
if (!m) fail(`origin is not a GitHub URL: ${url}`);
const repo = `${m[1]}/${m[2]}`;
const local = run('git', ['rev-parse', 'HEAD']);
const info = JSON.parse(run('gh', ['api', `repos/${repo}`]));
if (info.visibility !== 'public') fail(`${repo} is ${info.visibility}`);
const remote = run('gh', ['api', `repos/${repo}/commits/${info.default_branch}`, '--jq', '.sha']);
if (remote !== local) fail(`remote ${info.default_branch} ${remote} != local HEAD ${local}`);
const tree = JSON.parse(run('gh', ['api', `repos/${repo}/git/trees/${remote}?recursive=1`]));
const bad = tree.tree.filter((t) => t.type === 'blob' && /\.(bin|zip|pcap|pcapng|dis|rcc|cuebmf|qml|exe)$/i.test(t.path));
if (bad.length) fail('forbidden files on GitHub: ' + bad.map((t) => t.path).join(', '));
console.log(`${repo} public, ${info.default_branch} = ${local.slice(0, 12)}, ${tree.tree.length} tree entries`);
console.log('G11 PUSHED HEAD MATCHES');
