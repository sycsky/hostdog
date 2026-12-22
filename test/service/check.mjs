// Installs hostdog as a real service and uses it. Needs root through sudo and changes the machine, so it only runs on
// throwaway machines: CI=true node test/service/check.mjs
import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

if (process.env.CI !== 'true') throw new Error('this installs a system service: only run it on a throwaway machine, with CI=true');
const PORT = 4873;
const dir = realpathSync(mkdtempSync(join(tmpdir(), 'hostdog-service-')));
const sh = (cmd, o = {}) => execFileSync('bash', ['-euo', 'pipefail', '-c', cmd], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'], ...o }).trim();
const wait = async (what, fn, sec = 40) => {
  for (const end = Date.now() + sec * 1000; ; await new Promise((r) => setTimeout(r, 500))) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out: ${what}`);
  }
};
let failed = 0;
const step = async (name, fn) => {
  const started = Date.now();
  try {
    await fn();
    console.log(`ok    ${name} (${((Date.now() - started) / 1000).toFixed(1)} s)`);
  } catch (e) {
    failed++;
    console.log(`FAIL  ${name}\n      ${String(e?.message ?? e).split('\n').slice(0, 12).join('\n      ')}`);
  }
};

// Packages of this source as three versions, asking the stand-in instead of npm. 9.0.2 passes the first check and then does not run.
mkdirSync(join(dir, 'reg'));
sh(`cp -r dist web rules package.json LICENSE README.md README.zh-CN.md SECURITY.md CHANGELOG.md ${dir}/ && cd ${dir} && sed -i "s#'https://registry.npmjs.org'#'http://127.0.0.1:${PORT}'#" dist/update.js && grep -q ${PORT} dist/update.js
for v in 9.0.0 9.0.1 9.0.2; do npm version $v --no-git-tag-version --silent >/dev/null; if [ $v = 9.0.2 ]; then echo 'throw new Error("made to fail");' > dist/daemon.js; fi; npm pack --ignore-scripts --silent --pack-destination reg >/dev/null; done`);
const offer = (v) => writeFileSync(join(dir, 'reg/latest'), v);
offer('9.0.0');
const registry = spawn(process.execPath, ['test/service/registry.mjs', join(dir, 'reg'), String(PORT)], { stdio: 'inherit' });

const messages = [];
const hook = createServer((q, r) => {
  let body = '';
  q.on('data', (d) => (body += d)).on('end', () => { messages.push(body); r.end('ok'); });
}).listen(4874, '127.0.0.1');
const got = (text) => messages.some((m) => m.includes(text));

const version = () => JSON.parse(readFileSync('/opt/hostdog/package.json', 'utf8')).version;
const active = () => spawnSync('systemctl', ['is-active', '--quiet', 'hostdog']).status === 0;
const status = () => JSON.parse(sh('hostdog status --json || true'));

let ui;
let output = '';
let session;
const call = async (method, path, body) => {
  const r = await fetch(`http://127.0.0.1:8377${path}`, { method, headers: { ...(session ? { 'x-hostdog-session': session } : {}), ...(body ? { 'content-type': 'application/json' } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) });
  return r.json();
};
const update = async (v) => {
  offer(v);
  await call('POST', '/api/update/check', {});
  assert.equal((await call('GET', '/api/state')).update.latest, v);
  assert.deepEqual(await call('POST', '/api/update', {}), { ok: true });
};
const settled = () => wait('the update to end', async () => {
  const s = await call('GET', '/api/state').catch(() => undefined);
  return s && !s.update.running ? s : undefined;
}, 90);

await step('setup installs and starts the service', () => {
  writeFileSync(join(dir, 'c.json'), JSON.stringify({ lang: 'en', minNotify: 'medium', channels: [{ type: 'webhook', url: 'http://127.0.0.1:4874/' }] }));
  sh(`npm install -g ${dir}/reg/hostdog-9.0.0.tgz --silent`);
  console.log(sh(`hostdog setup --config ${dir}/c.json --yes`).split('\n').slice(-6).join('\n'));
  assert.ok(active());
  assert.equal(version(), '9.0.0');
  assert.equal(sh("systemctl show hostdog -p User --value"), 'hostdog');
  assert.equal(sh("sudo stat -c '%a %U:%G' /etc/hostdog/config.json"), '640 root:hostdog');
  assert.equal(sh('find /opt/hostdog ! -user root -o -perm /022 ! -type l | wc -l'), '0');
});

await step('every check has full access', async () => {
  const s = await wait('the first status', () => { const x = status(); return x.collectors?.length === 4 && x; });
  await new Promise((r) => setTimeout(r, 6000));
  for (const c of status().collectors) assert.equal(c.state, 'ok', `${c.name}: ${c.detail}`);
  assert.ok(s);
  console.log(sh('hostdog doctor || true'));
});

await step('a new system user, a program in /tmp and a changed key file raise alerts', async () => {
  sh('sudo useradd -o -u 0 -g 0 -M intruder');
  sh(`cp /bin/bash ${dir}/dropper`);
  const dropper = spawn(`${dir}/dropper`, ['-c', 'read x']);
  sh("sudo mkdir -p /root/.ssh && echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEVYQU1QTEVFWEFNUExFRVhBTVBMRUVYQU1QTEVF x@y' | sudo tee -a /root/.ssh/authorized_keys >/dev/null");
  try {
    await wait('the key alert', () => got('/root/.ssh/authorized_keys'));
    await wait('the program alert', () => got('/dropper'));
    await wait('the user alert', () => got('intruder'));
  } finally {
    dropper.kill();
    sh("sudo sed -i '/^intruder:/d' /etc/passwd /etc/shadow");
  }
});

await step('the settings page: its web server is not root, and saving restarts the service', async () => {
  ui = spawn('hostdog', ['ui'], { stdio: ['ignore', 'pipe', 'inherit'] });
  ui.stdout.on('data', (d) => (output += d));
  const token = await wait('the link', () => /#token=([\w-]+)/.exec(output)?.[1]);
  session = (await call('POST', '/api/login', { token })).session;
  assert.equal(sh("ps -o user= -p $(pgrep -f '[_]_ui-server' | head -1)"), 'hostdog');
  const pid = sh('systemctl show hostdog -p MainPID --value');
  const { config: c, revision, service } = await call('GET', '/api/state');
  assert.equal(service, true);
  const edit = { revision, lang: c.lang, minNotify: 'high', digestHour: c.digestHour, disabledRules: c.disabledRules, channels: c.channels.map((x) => ({ keep: x.keep, type: x.type })), agent: { backend: 'none', maxPerHour: c.agent.maxPerHour, maxBudgetUsd: c.agent.maxBudgetUsd }, inspection: c.inspection };
  assert.deepEqual(await call('POST', '/api/config', edit), { ok: true, restarted: true });
  assert.notEqual(sh('systemctl show hostdog -p MainPID --value'), pid);
  assert.equal(JSON.parse(sh('sudo cat /etc/hostdog/config.json')).minNotify, 'high');
});

await step('an update that was not built by the repository is refused', async () => {
  writeFileSync(join(dir, 'reg/bad'), '');
  await update('9.0.1');
  assert.match((await settled()).update.error, /cannot be shown to come from/);
  assert.equal(version(), '9.0.0');
  rmSync(join(dir, 'reg/bad'));
});

await step('one click updates the service, and the page stays signed in', async () => {
  await update('9.0.1');
  const s = await wait('the new version', async () => { const x = await call('GET', '/api/state').catch(() => undefined); return x?.version === '9.0.1' && x; }, 90);
  assert.equal(s.config.minNotify, 'high');
  assert.equal(version(), '9.0.1');
  assert.ok(active());
  assert.equal(sh("ps -o user= -p $(pgrep -f '[_]_ui-server' | head -1)"), 'hostdog');
  assert.equal(sh('ls -d /opt/hostdog*'), '/opt/hostdog');
});

await step('a version that does not stay up is taken back', async () => {
  await update('9.0.2');
  const s = await settled();
  assert.match(s.update.error, /did not stay up.*previous version is running again/s);
  assert.equal(s.version, '9.0.1');
  assert.equal(version(), '9.0.1');
  assert.ok(active());
});

await step('the command line: an old copy cannot take the service back; upgrade says when all is well', () => {
  offer('9.0.1');
  assert.match(sh('hostdog upgrade'), /9\.0\.1 is the newest/);
  const r = spawnSync('sudo', [process.execPath, `${sh('npm root -g')}/hostdog/dist/cli.js`, '__apply', 'upgrade'], { encoding: 'utf8' });
  assert.match(r.stderr, /newer \(9\.0\.1\)/);
});

await step('uninstall leaves nothing behind', async () => {
  const closed = new Promise((r) => ui.on('exit', r));
  sh("sudo pkill -INT -f '[c]li.js ui' || true");
  await closed;
  sh('hostdog uninstall --purge --yes');
  assert.ok(!active());
  assert.equal(sh('ls -d /opt/hostdog* /etc/hostdog /var/lib/hostdog /etc/systemd/system/hostdog.service 2>/dev/null | wc -l || true'), '0');
  assert.notEqual(spawnSync('id', ['hostdog']).status, 0);
});

if (failed) console.log(sh('sudo journalctl -u hostdog -n 60 --no-pager || true'));
console.log(failed ? `${failed} FAILED` : 'all passed');
registry.kill();
hook.close();
hook.closeAllConnections();
process.exit(failed ? 1 : 0);
