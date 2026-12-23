import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { ConfigError, defaultConfig, parseConfig, type ChannelConfig } from '../src/config.ts';
import type { Message } from '../src/format.ts';
import { save, type SaveOptions } from '../src/ui/broker.ts';
import { applyEdit, configView, revisionOf, type Candidate } from '../src/ui/edit.ts';
import { publicAddress } from '../src/ui/proxy.ts';
import { Store } from '../src/store.ts';
import { startUi, type Ui } from '../src/ui/server.ts';
import type { AgentConfig } from '../src/config.ts';

const SECRETS = ['HOOKSECRET', 'SIGNSECRET', '123:BOTSECRET', 'sk-ant-KEYSECRET', 'OTHERSECRET'];
const CONFIG = {
  lang: 'en',
  channels: [
    { type: 'feishu', url: 'https://open.feishu.cn/hook/HOOKSECRET', secret: 'SIGNSECRET' },
    { type: 'telegram', token: '123:BOTSECRET', chatId: '42' },
  ],
  agent: { backend: 'claude', path: '/usr/bin/claude', model: 'haiku', env: { ANTHROPIC_API_KEY: 'sk-ant-KEYSECRET', HTTPS_PROXY: 'http://u:OTHERSECRET@p' } },
};
const AGENTS: Candidate[] = [
  { backend: 'claude', path: '/usr/bin/claude', problem: null },
  { backend: 'pi', path: '/usr/bin/pi', problem: null },
  { backend: 'pi', path: '/home/x/pi', problem: 'owned by uid 1000' },
];

/** What the page sends when nothing was changed. */
function edit(cfg = parseConfig(CONFIG)) {
  const v = configView(cfg);
  return {
    lang: v.lang, minNotify: v.minNotify, digestHour: v.digestHour, inspection: v.inspection as unknown, disabledRules: v.disabledRules,
    agent: { ...v.agent } as Record<string, unknown>,
    channels: v.channels.map((c) => ({ keep: c.keep, type: c.type })) as Array<Record<string, unknown>>,
  };
}

/** Tests never ask npm for anything. */
const offline = { newest: async () => '0.0.1', update: async () => ({ ok: true }) };

let dir: string;
let ui: Ui;
let session: string;
const sent: Array<[ChannelConfig, Message]> = [];
const tried: AgentConfig[] = [];
const file = () => join(dir, 'config.json');

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'hostdog-'));
  process.env['HOSTDOG_STATE'] = join(dir, 'state');
  writeFileSync(file(), JSON.stringify(CONFIG), { mode: 0o600 });
  ui = await startUi({ configPath: file(), port: 0, service: false, save: async (e) => save(e, { path: file() }), ...offline, send: async (c, m) => void sent.push([c, m]),
    analyse: async (a) => {
      tried.push(a);
      if (a.model === 'broken') throw new Error('Not logged in');
      return { analysis: { verdict: 'benign', confidence: 1, severity: 'low', summary: 'fine\u001b[31m', attackChain: '', actions: [] }, costUsd: 0.001 };
    } });
});
after(() => {
  ui.close();
  rmSync(dir, { recursive: true });
});

interface Reply { status: number; headers: Record<string, unknown>; text: string }
function call(method: string, path: string, o: { body?: unknown; headers?: Record<string, string>; port?: number } = {}): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const r = request({ host: '127.0.0.1', port: o.port ?? ui.port, method, path, headers: { ...(o.body === undefined ? {} : { 'content-type': 'application/json' }), ...o.headers } }, (res) => {
      let text = '';
      res.on('data', (d) => (text += d)).on('end', () => resolve({ status: res.statusCode!, headers: res.headers, text }));
    });
    r.on('error', reject);
    r.end(o.body === undefined ? undefined : typeof o.body === 'string' ? o.body : JSON.stringify(o.body));
  });
}
const authed = (method: string, path: string, body?: unknown) => call(method, path, { ...(body === undefined ? {} : { body }), headers: { 'x-hostdog-session': session } });

test('nothing but the page itself is available before signing in', async () => {
  assert.equal((await call('GET', '/')).status, 200);
  for (const [m, p] of [['GET', '/api/state'], ['GET', '/api/alerts'], ['POST', '/api/config'], ['POST', '/api/test-channel'], ['POST', '/api/test-agent'], ['POST', '/api/inspect'], ['POST', '/api/account/status'], ['POST', '/api/account/login'], ['POST', '/api/account/code'], ['POST', '/api/account/logout']] as const)
    assert.equal((await call(m, p, m === 'POST' ? { body: {} } : {})).status, 401, p);
  assert.equal((await call('GET', '/api/state', { headers: { 'x-hostdog-session': 'undefined' } })).status, 401);
  assert.equal((await call('POST', '/api/login', { body: { token: 'wrong' } })).status, 401);
  assert.equal((await call('POST', '/api/login', { body: 'null' })).status, 401);
});

test('the link works once', async () => {
  const first = await call('POST', '/api/login', { body: { token: ui.token } });
  session = (JSON.parse(first.text) as { session: string }).session;
  assert.ok(session.length > 40 && session !== ui.token);
  assert.equal((await call('POST', '/api/login', { body: { token: ui.token } })).status, 410);
  assert.equal((await authed('GET', '/api/state')).status, 200);
});

test('requests from other sites and names are refused', async () => {
  const auth = { 'x-hostdog-session': session };
  assert.equal((await call('GET', '/', { headers: { host: 'evil.example' } })).status, 403, 'DNS rebinding');
  assert.equal((await call('GET', '/', { headers: { host: '127.0.0.1.evil.example:80' } })).status, 403);
  assert.equal((await call('GET', '/api/state', { headers: { ...auth, origin: 'https://evil.example' } })).status, 403);
  assert.equal((await call('GET', '/api/state', { headers: { ...auth, host: 'localhost:9999', origin: 'http://localhost:9999' } })).status, 200, 'an SSH tunnel on another port');
  assert.equal((await call('POST', '/api/test-channel', { body: '{}', headers: { ...auth, 'content-type': 'text/plain' } })).status, 415);
});

const SCRIPTS = ['/theme.js', '/app.js', '/dom.js', '/i18n.js', '/icons.js'];

test('only the page files are served, with strict headers', async () => {
  for (const p of ['/../package.json', '/package.json', '/%2e%2e/package.json', '/constructor', '/__proto__']) assert.equal((await authed('GET', p)).status, 404, p);
  const r = await call('GET', '/');
  assert.match(String(r.headers['content-security-policy']), /default-src 'none'.*frame-ancestors 'none'/);
  assert.equal(r.headers['cache-control'], 'no-store');
  assert.ok(!/<script(?! src)|\son\w+=|style="/.test(r.text), 'no inline code, which the policy would block');
  for (const f of SCRIPTS) {
    const { status, text } = await call('GET', f);
    assert.equal(status, 200, f);
    assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write|setHTML|DOMParser|\beval\b/.test(text), `${f}: text from attackers is never parsed as HTML`);
  }
  assert.equal((await call('GET', '/inter.woff2')).headers['content-type'], 'font/woff2');
  assert.ok(!/url\(['"]?(?:https?:)?\/\//.test((await call('GET', '/style.css')).text), 'nothing is loaded from other sites');
});

test('secrets never reach the browser', async () => {
  const { text } = await authed('GET', '/api/state');
  for (const s of SECRETS) assert.ok(!text.includes(s), s);
  assert.match(text, /"site":"open\.feishu\.cn"/);
  assert.match(text, /"keyNames":\["ANTHROPIC_API_KEY"\]/);
});

test('an unchanged save keeps every stored secret, and the file stays private', async () => {
  const r = await authed('POST', '/api/config', { ...edit(), revision: revisionOf(file()) });
  assert.deepEqual(JSON.parse(r.text), { ok: true, restarted: false });
  const saved = readFileSync(file(), 'utf8');
  for (const s of SECRETS) assert.ok(saved.includes(s), s);
  assert.equal(statSync(file()).mode & 0o007, 0);
});

test('a save based on an old version is refused', async () => {
  const r = await authed('POST', '/api/config', { ...edit(), revision: 'old' });
  assert.deepEqual(JSON.parse(r.text), { ok: false, code: 'conflict' });
});

test('a stored channel can be tested without sending its secret to the browser', async () => {
  const r = await authed('POST', '/api/test-channel', { channel: { keep: 0, type: 'feishu' } });
  assert.deepEqual(JSON.parse(r.text), { ok: true });
  assert.equal(sent[0]![0].url, CONFIG.channels[0]!.url);
  assert.match(sent[0]![1].title, /TEST/);
  const bad = await authed('POST', '/api/test-channel', { channel: { type: 'slack', url: 'http://10.0.0.1/' } });
  assert.match(bad.text, /must use https/);
  assert.equal(sent.length, 1);
});

test('the Agent can be tried with unsaved settings, but only a program the page may choose', async () => {
  const before = readFileSync(file(), 'utf8');
  const agent = { ...edit().agent, model: 'sonnet', key: { name: 'ANTHROPIC_API_KEY', value: 'sk-new' } };
  const r = JSON.parse((await authed('POST', '/api/test-agent', { agent })).text) as Record<string, unknown>;
  assert.equal(r['ok'], true);
  assert.equal(r['summary'], 'fine');
  assert.equal(tried[0]!.env['ANTHROPIC_API_KEY'], 'sk-new');
  assert.ok(tried[0]!.timeoutSec <= 50, 'answers before a gateway gives up');
  assert.equal(readFileSync(file(), 'utf8'), before);
  assert.match((await authed('POST', '/api/test-agent', { agent: { ...agent, model: 'broken' } })).text, /Not logged in/);
  for (const bad of [{ ...agent, path: '/tmp/evil' }, { ...agent, backend: 'none' }, { ...agent, auth: 'cookie' }, null])
    assert.match((await authed('POST', '/api/test-agent', { agent: bad })).text, /"ok":false/, JSON.stringify(bad));
  assert.equal(tried.length, 2);
});

test('account actions refuse programs the page may not choose', async () => {
  for (const action of ['status', 'login', 'code', 'logout'])
    for (const path of ['/tmp/evil', '', '../claude', null]) assert.match((await authed('POST', `/api/account/${action}`, { path, code: 'x#yyyyyyyy' })).text, /choose one of the programs/, `${action} ${path}`);
  assert.equal((await authed('POST', '/api/account/cancel', {})).text, '{"ok":true}');
  assert.equal((await authed('POST', '/api/account/other', {})).status, 404);
});

test('the overview counts whole hours, and compares with the day before', async () => {
  const store = new Store(join(dir, 'state'));
  const hour = Math.floor(Date.now() / 3600_000) * 3600_000;
  const add = (id: string, ts: number, severity: 'high' | 'low') => store.addAlert({ id, ts, ruleId: 'r', severity, title: { en: 'x', zh: 'x' }, event: { ts, type: 'x', fields: {} }, count: 1, suppressed: 0 }, 'notified');
  const read = async () => JSON.parse((await authed('GET', '/api/state')).text) as { last24h: Record<string, number>; before24h: Record<string, number>; hours: Array<Record<string, number>>; alertsTag: string; agentRun: unknown };
  const empty = await read();
  assert.equal(empty.agentRun, null);
  add('now', hour, 'high');
  add('oldest', hour - 23 * 3600_000, 'low');
  add('yesterday', hour - 23 * 3600_000 - 1, 'low');
  store.setKv('agent', JSON.stringify({ ts: 5, error: 'Not logged in' }));
  const s = await read();
  assert.deepEqual([s.last24h['high'], s.last24h['low'], s.before24h['low']], [1, 1, 1]);
  assert.deepEqual([s.hours.length, s.hours[23]!['high'], s.hours[0]!['low'], s.hours[0]!['ts']], [24, 1, 1, hour - 23 * 3600_000]);
  assert.notEqual(s.alertsTag, empty.alertsTag);
  assert.deepEqual(s.agentRun, { ts: 5, error: 'Not logged in' });
  store.setAlertStatus('now', 'archived');
  store.close();
  assert.notEqual((await read()).alertsTag, s.alertsTag, 'a changed status reloads the list');
});

test('an inspection is started by the monitor, never by the page', async () => {
  const inspect = async () => JSON.parse((await authed('POST', '/api/inspect', {})).text) as object;
  const read = async () => (JSON.parse((await authed('GET', '/api/state')).text) as { inspection: { running: number | null; requested: boolean; next: number; history: Array<Record<string, unknown>> } }).inspection;
  assert.deepEqual(await inspect(), { ok: false, code: 'not-running' });
  const store = new Store(join(dir, 'state'));
  store.setKv('inspection.request', '5');
  assert.equal((await read()).requested, false, 'left over from a monitor that is gone');
  store.setKv('inspection.request', '');
  store.setKv('status', JSON.stringify({ beat: Date.now(), collectors: [] }));
  assert.deepEqual(await inspect(), { ok: true });
  assert.ok(Number(store.getKv('inspection.request')) > 0);
  assert.equal((await read()).requested, true);
  store.setKv('inspection.request', '');
  store.setKv('inspection.running', '7');
  await inspect();
  assert.equal(store.getKv('inspection.request'), '', 'one at a time');
  store.setKv('inspections', JSON.stringify([{ ts: 1, ms: 2, manual: false, error: null, summary: 'a\u202eb', findings: [], checked: {}, gaps: ['x\ny'], costUsd: null }]));
  const s = await read();
  assert.deepEqual([s.running, s.history[0]!['summary'], s.history[0]!['gaps']], [7, 'a b', ['x ⏎ y']]);
  assert.equal(new Date(s.next).getHours(), 4);
  store.setKv('status', '{}');
  store.close();
});

test('edits: the inspection', () => {
  const cfg = parseConfig(CONFIG);
  const inspection = { hour: null, model: 'opus', maxBudgetUsd: 1, notes: ' line one\nline two ' };
  assert.deepEqual(applyEdit(cfg, { ...edit(), inspection }, AGENTS).inspection, { ...inspection, notes: 'line one\nline two' });
});

test('edits: channels', () => {
  const cfg = parseConfig(CONFIG);
  const next = applyEdit(cfg, { ...edit(), channels: [{ keep: 1, type: 'telegram', chatId: '77' }, { type: 'slack', url: 'https://hooks.slack.com/x' }, { keep: 0, type: 'feishu', dropSecret: true }] }, AGENTS);
  assert.deepEqual(next.channels, [
    { type: 'telegram', token: '123:BOTSECRET', chatId: '77' },
    { type: 'slack', url: 'https://hooks.slack.com/x' },
    { type: 'feishu', url: 'https://open.feishu.cn/hook/HOOKSECRET' },
  ]);
  for (const c of [{ keep: 0, type: 'slack' }, { keep: 9, type: 'slack' }, { type: 'feishu' }, { type: 'x', url: 'https://x' }, { type: 'slack', url: 'https://x\n' }])
    assert.throws(() => applyEdit(cfg, { ...edit(), channels: [c] }, AGENTS), ConfigError, JSON.stringify(c));
});

test('edits: the page cannot choose which code runs', () => {
  const cfg = parseConfig(CONFIG);
  const agent = (a: object) => applyEdit(cfg, { ...edit(), agent: { ...edit().agent, ...a } }, AGENTS).agent;
  assert.equal(agent({ backend: 'pi', path: '/usr/bin/pi', model: 'local/m' }).path, '/usr/bin/pi');
  assert.equal(agent({ auth: 'account' }).auth, 'account');
  assert.equal(agent({ effort: 'high' }).effort, 'high');
  assert.equal(applyEdit(parseConfig({ ...CONFIG, agent: { ...CONFIG.agent, effort: 'high' } }), { ...edit(), agent: { ...edit().agent, effort: undefined } }, AGENTS).agent.effort, 'high', 'a page from before the update keeps it');
  for (const effort of ['off', '--x', 5, null]) assert.throws(() => agent({ effort }), ConfigError, String(effort));
  assert.throws(() => agent({ auth: 'cookie' }), ConfigError);
  for (const path of ['/tmp/evil', '/home/x/pi', '/usr/bin/claude', '../pi', '']) assert.throws(() => agent({ backend: 'pi', path }), ConfigError, path);
  for (const name of ['NODE_OPTIONS', 'LD_PRELOAD', 'PATH', 'HOME', 'ANTHROPIC_BASE_URL', 'x_API_KEY', '__proto__'])
    assert.throws(() => agent({ key: { name, value: 'x' } }), ConfigError, name);
  assert.throws(() => agent({ model: '--dangerously-skip-permissions' }), ConfigError);
  const e = agent({ key: { name: 'OPENAI_API_KEY', value: 'new' } }).env;
  assert.deepEqual(e, { ...CONFIG.agent.env, OPENAI_API_KEY: 'new' });
  // Settings the page does not offer cannot be slipped in.
  const extra = applyEdit(cfg, { ...edit(), rules: { dir: '/tmp' }, collectors: {}, host: 'x', agent: { ...edit().agent, env: { A: 'b' }, timeoutSec: 1 } }, AGENTS);
  assert.deepEqual(extra, cfg);
});

test('edits: wrong types and ranges are refused', () => {
  const cfg = defaultConfig();
  const base = edit(cfg);
  for (const bad of [null, {}, { ...base, lang: 'fr' }, { ...base, digestHour: 25 }, { ...base, inspection: null }, ...[{ hour: 25 }, { hour: 1.5 }, { model: '--x' }, { maxBudgetUsd: '1' }, { notes: 'a\u0000' }, { notes: 'x'.repeat(2001) }].map((x) => ({ ...base, inspection: { ...cfg.inspection, ...x } })), { ...base, minNotify: 1 }, { ...base, disabledRules: [1] }, { ...base, agent: { ...base.agent, maxPerHour: '5' } }, { ...base, channels: Array(21).fill({}) }])
    assert.throws(() => applyEdit(cfg, bad, AGENTS), ConfigError, JSON.stringify(bad)?.slice(0, 80));
});

test('if the service does not start with the new settings, the old ones return', () => {
  const f = join(dir, 'rollback.json');
  writeFileSync(f, JSON.stringify({ lang: 'en' }), { mode: 0o600 });
  const seen: string[] = [];
  const o: SaveOptions = { path: f, restart: () => {
    seen.push((JSON.parse(readFileSync(f, 'utf8')) as { lang: string }).lang);
    if (seen.length === 1) throw new Error('did not stay up');
  } };
  const r = save({ ...edit(defaultConfig()), lang: 'zh', revision: revisionOf(f) }, o);
  assert.equal(r.code, 'rolled-back');
  assert.deepEqual(seen, ['zh', 'en']);
  assert.equal(readFileSync(f, 'utf8'), JSON.stringify({ lang: 'en' }));
});

test('an invalid edit leaves the file alone', () => {
  const before = readFileSync(file(), 'utf8');
  assert.equal(save({ ...edit(), channels: [{ type: 'slack', url: 'http://x' }], revision: revisionOf(file()) }, { path: file() }).code, 'invalid');
  chmodSync(file(), 0o600);
  assert.equal(readFileSync(file(), 'utf8'), before);
  assert.ok(!existsSync(`${file()}.tmp`));
});

test('code-server forwarding addresses', () => {
  assert.deepEqual(publicAddress('https://Code.example.com/proxy/{{port}}/', 8377), { url: 'https://code.example.com/proxy/8377/', host: 'code.example.com', origin: 'https://code.example.com' });
  assert.equal(publicAddress('//{{port}}.example.com', 8377).url, 'https://8377.example.com/');
  assert.equal(publicAddress('https://x.example:8443/proxy/{{port}}', 1).url, 'https://x.example:8443/proxy/1/');
  for (const bad of ['http://x.example/proxy/{{port}}/', './proxy/{{port}}', 'https://x.example/', 'https://u:p@x.example/{{port}}/', '//{{port}}.{{host}}', 'https://x.example/{{port}}/?a=1', 'javascript:{{port}}'])
    assert.throws(() => publicAddress(bad, 1), /cannot use the forwarding address/, bad);
});

test('through code-server, one more host is accepted, and only with its own origin', async () => {
  const u = await startUi({ configPath: file(), port: 0, service: false, save: async () => ({ ok: true }), ...offline, proxyUrl: 'https://code.example.com/proxy/{{port}}/' });
  try {
    assert.equal(u.url, `https://code.example.com/proxy/${u.port}/`);
    const get = async (headers: Record<string, string>) => (await call('GET', '/', { port: u.port, headers })).status;
    assert.equal(await get({ host: 'code.example.com' }), 200);
    assert.equal(await get({ host: 'code.example.com', origin: 'https://code.example.com' }), 200);
    assert.equal(await get({ host: '127.0.0.1:1' }), 200);
    for (const h of [{ host: 'other.example.com' }, { host: 'x.code.example.com' }, { host: 'code.example.com', origin: 'https://other.example.com' }, { host: 'code.example.com', origin: 'http://code.example.com' }, { host: '127.0.0.1:1', origin: 'https://code.example.com' }])
      assert.equal(await get(h as Record<string, string>), 403, JSON.stringify(h));
    assert.equal((await call('GET', '/api/state', { port: u.port, headers: { host: 'code.example.com' } })).status, 401, 'the one-time link is still needed');
  } finally {
    u.close();
  }
});

test('the page only uses relative addresses, so it works below /proxy/<port>/', async () => {
  assert.ok(!/(?:src|href)="\//.test((await call('GET', '/')).text));
  for (const f of SCRIPTS) assert.ok(!/(?:['"`]|from ')\/(?:api|app|style|dom|i18n|icons)/.test((await call('GET', f)).text), f);
});

test('closes when idle; background refreshes do not keep it open', async () => {
  const u = await startUi({ configPath: file(), port: 0, service: false, save: async () => ({ ok: true }), ...offline, idleMs: 400 });
  const login = await call('POST', '/api/login', { body: { token: u.token }, port: u.port });
  const id = (JSON.parse(login.text) as { session: string }).session;
  const started = Date.now();
  const refresh = setInterval(() => void call('GET', '/api/state', { port: u.port, headers: { 'x-hostdog-session': id, 'x-background': '1' } }).catch(() => {}), 100);
  assert.equal(await u.closed, 'idle');
  clearInterval(refresh);
  assert.ok(Date.now() - started < 1500);
  await assert.rejects(call('GET', '/', { port: u.port }));
});

test('updates: shown, started once, and refused during an inspection or where npm has to do it', async () => {
  let finish: (r: { ok: boolean; error?: string }) => void = () => {};
  const asked: Array<{ session: string; port: number }> = [];
  const make = (o: object) => startUi({ configPath: file(), port: 0, service: false, save: async () => ({ ok: true }), newest: async () => '99.0.0', update: (p) => (asked.push(p), new Promise((r) => (finish = r))), place: { mode: 'global', can: true, command: 'x' }, ...o });
  const u = await make({});
  const byHand = await make({ place: { mode: 'source', can: false, command: 'git pull' } });
  try {
    assert.equal((await call('POST', '/api/update', { port: u.port, body: {} })).status, 401);
    const id = (JSON.parse((await call('POST', '/api/login', { body: { token: u.token }, port: u.port })).text) as { session: string }).session;
    const api = async (method: string, path: string, session = id, port = u.port) => JSON.parse((await call(method, path, { port, headers: { 'x-hostdog-session': session }, ...(method === 'POST' ? { body: {} } : {}) })).text);
    await api('GET', '/api/state');
    const { update } = await api('GET', '/api/state');
    assert.deepEqual([update.latest, update.available, update.can, update.running], ['99.0.0', true, true, false]);

    const store = new Store(join(dir, 'state'));
    store.setKv('status', JSON.stringify({ beat: Date.now(), pid: process.pid, collectors: [], outbox: 0 }));
    store.setKv('inspection.running', String(Date.now()));
    assert.equal((await api('POST', '/api/update')).code, 'inspecting');
    store.setKv('inspection.running', '');
    store.close();

    assert.deepEqual(await api('POST', '/api/update'), { ok: true });
    await api('POST', '/api/update');
    assert.deepEqual(asked, [{ session: id, port: u.port }]);
    assert.equal((await api('GET', '/api/state')).update.running, true);
    finish({ ok: false, error: 'no\u001b[31m luck' });
    await new Promise((r) => setTimeout(r, 20));
    const after = (await api('GET', '/api/state')).update;
    assert.deepEqual([after.running, after.error], [false, 'no luck']);

    const other = (JSON.parse((await call('POST', '/api/login', { body: { token: byHand.token }, port: byHand.port })).text) as { session: string }).session;
    assert.equal((await api('POST', '/api/update', other, byHand.port)).code, 'by-hand');
    assert.equal(asked.length, 1);
  } finally {
    u.close();
    byHand.close();
  }
});

test('after an update the open page stays signed in, and no link works', async () => {
  const resume = 'r'.repeat(43);
  const u = await startUi({ configPath: file(), port: 0, service: false, save: async () => ({ ok: true }), ...offline, resume });
  try {
    assert.equal((await call('GET', '/api/state', { port: u.port, headers: { 'x-hostdog-session': resume } })).status, 200);
    assert.equal((await call('GET', '/api/state', { port: u.port, headers: { 'x-hostdog-session': 'x'.repeat(43) } })).status, 401);
    assert.equal((await call('POST', '/api/login', { body: { token: u.token }, port: u.port })).status, 410);
  } finally {
    u.close();
  }
});

test('"hostdog ui" reports a port that is in use and exits', () => {
  // The test server above already uses this port.
  const cli = new URL('../src/cli.ts', import.meta.url).pathname;
  const r = spawnSync(process.execPath, ['--experimental-strip-types', '--no-warnings', cli, 'ui', '--config', file(), '--port', String(ui.port)], { encoding: 'utf8', timeout: 10_000 });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /is in use/);
});
