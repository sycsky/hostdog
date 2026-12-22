import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { AuthParser, parseJournalLine } from '../src/collectors/journal.ts';
import { BUILTIN_RULES } from '../src/config.ts';
import { Engine } from '../src/engine.ts';
import { loadRules } from '../src/rules.ts';
import { Access, type Answer } from '../src/ui/access.ts';
import { savePassword } from '../src/ui/broker.ts';
import { hashPassword, isPasswordHash, matches, newSetup, pageAddress, readPage, weakness, type PasswordHash } from '../src/ui/page.ts';
import { startUi, type Ui } from '../src/ui/server.ts';

const GOOD = 'correct horse 电池';
const OTHER = 'another good one';
let dir: string;
let hash: PasswordHash;
let count = 0;

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'hostdog-page-'));
  process.env['HOSTDOG_STATE'] = join(dir, 'state');
  writeFileSync(join(dir, 'config.json'), '{"lang":"en"}');
  hash = await hashPassword(GOOD);
});
after(() => rmSync(dir, { recursive: true }));

function settings(more: object = {}): string {
  const file = join(dir, `ui${count++}.json`);
  writeFileSync(file, JSON.stringify({ port: 8377, proxyUrl: null, password: hash, setup: null, ...more }));
  return file;
}

/** With a clock that only moves when told to, and sessions that outlive the object, as in the database. */
function access(file: string) {
  const world = { now: 1_000_000, stored: '' };
  const make = () => new Access({ file, now: () => world.now, load: () => world.stored, save: (s) => void (world.stored = s), write: async (p) => savePassword(p, file) });
  return { world, make, a: make() };
}
const sessionOf = (r: Answer): string => {
  assert.ok(r.ok && r.session, JSON.stringify(r));
  return r.session;
};

test('only a salted hash of the password is stored', async () => {
  assert.ok(!JSON.stringify(hash).includes(GOOD));
  assert.notEqual((await hashPassword(GOOD)).hash, hash.hash);
  assert.ok(isPasswordHash(hash));
  assert.equal(await matches(GOOD, hash), true);
  assert.equal(await matches(GOOD.normalize('NFD'), hash), true);
  for (const wrong of ['', GOOD + ' ', GOOD.slice(0, -1), 'x'.repeat(5000)]) assert.equal(await matches(wrong, hash), false);
});

test('passwords that are easy to guess are refused', () => {
  for (const p of ['', 'short', '九个字符不够长啊啊']) assert.equal(weakness(p), 'short', p);
  for (const p of ['1234567890', 'Password123', 'aaaaaaaaaaaa', 'abababababab', 'qwertyuiop1', 'hostdog12345']) assert.equal(weakness(p), 'simple', p);
  assert.equal(weakness('x1y2z'.repeat(50)), 'long');
  for (const p of [GOOD, 'qwertyuiop is not enough', '这是一个很长的密码呀']) assert.equal(weakness(p), undefined, p);
});

test('the settings file is checked, and a damaged one lets nobody in', async () => {
  const file = settings({ proxyUrl: 'https://code.example.com/proxy/{{port}}/' });
  assert.equal(pageAddress(readPage(file)!), 'https://code.example.com/proxy/8377/');
  assert.equal(readPage(join(dir, 'missing.json')), undefined);
  for (const bad of [{ port: 0 }, { port: '8377' }, { proxyUrl: 1 }, { password: { ...hash, n: 2 ** 30 } }, { password: { ...hash, n: 40_000 } }, { password: { ...hash, extra: 1 } }, { password: 'x' }, { setup: { hash: 'x', until: 1 } }, { setup: {} }]) {
    const f = settings(bad);
    assert.throws(() => readPage(f), /damaged/, JSON.stringify(bad));
    assert.equal((await access(f).a.signIn(GOOD)).ok, false);
  }
});

test('a password opens a session that survives a restart and ends after 30 days', async () => {
  const { world, make, a } = access(settings());
  assert.equal(a.mode(), 'password');
  const s = sessionOf(await a.signIn(GOOD));
  assert.ok(!world.stored.includes(s), 'only a checksum is stored');
  assert.equal(a.valid(s), true);
  assert.equal(a.valid('x'.repeat(43)), false);
  assert.equal(make().valid(s), true);
  a.signOut(s);
  assert.equal(a.valid(s), false);
  assert.equal(make().valid(s), false);
  const t = sessionOf(await a.signIn(GOOD));
  world.now += 30 * 24 * 3600_000 + 1;
  assert.equal(a.valid(t), false);
});

test('guessing is slowed down, also for many guesses at once', async () => {
  const { world, a } = access(settings());
  for (let i = 1; i <= 4; i++) assert.deepEqual(await a.signIn('guess'), { ok: false, code: 'wrong' });
  assert.deepEqual(await a.signIn('guess'), { ok: false, code: 'wrong', wait: 30 });
  assert.deepEqual(await a.signIn(GOOD), { ok: false, code: 'wait', wait: 30 }, 'a right guess is not confirmed while waiting');
  world.now += 30_000;
  assert.deepEqual(await a.signIn('guess'), { ok: false, code: 'wrong', wait: 60 });
  world.now += 60_000;
  const burst = await Promise.all(Array.from({ length: 12 }, () => a.signIn('guess')));
  assert.equal(burst.filter((r) => !r.ok && r.code === 'wrong').length, 1);
  assert.ok(burst.every((r) => !r.ok));
  for (let i = 0; i < 8; i++) {
    world.now += 15 * 60_000;
    const r = await a.signIn('guess');
    assert.ok(!r.ok && r.code === 'wrong' && r.wait! <= 15 * 60);
  }
  world.now += 15 * 60_000;
  sessionOf(await a.signIn(GOOD));
  assert.deepEqual(await a.signIn('guess'), { ok: false, code: 'wrong' }, 'the right password starts the count again');
});

test('changing the password needs the current one, and ends every other session', async () => {
  const { a } = access(settings());
  const mine = sessionOf(await a.signIn(GOOD));
  const elsewhere = sessionOf(await a.signIn(GOOD));
  assert.deepEqual(await a.change('wrong', OTHER), { ok: false, code: 'wrong' });
  assert.deepEqual(await a.change(GOOD, 'short'), { ok: false, code: 'short' });
  assert.ok(a.valid(mine) && a.valid(elsewhere));
  const next = sessionOf(await a.change(GOOD, OTHER));
  assert.deepEqual([a.valid(next), a.valid(mine), a.valid(elsewhere)], [true, false, false]);
  assert.equal((await a.signIn(GOOD)).ok, false);
  sessionOf(await a.signIn(OTHER));
});

test('a link sets the password once, within a day, and also when guessing has locked the page', async () => {
  const { token, setup } = newSetup(1_000_000);
  const file = settings({ setup });
  const { world, a } = access(file);
  const old = sessionOf(await a.signIn(GOOD));
  for (let i = 0; i < 5; i++) await a.signIn('guess');
  assert.deepEqual(await a.setUp('x'.repeat(43), OTHER), { ok: false, code: 'link' });
  assert.deepEqual(await a.setUp(token, undefined), { ok: true });
  assert.deepEqual(await a.setUp(token, '1234567890'), { ok: false, code: 'simple' });
  const both = await Promise.all([a.setUp(token, OTHER), a.setUp(token, 'someone else was quicker')]);
  assert.deepEqual(both.map((r) => r.ok), [true, false]);
  assert.equal(a.valid(old), false);
  sessionOf(await a.signIn(OTHER));
  assert.equal(readPage(file)!.setup, null);

  const late = newSetup(1_000_000);
  const b = access(settings({ password: null, setup: late.setup }));
  assert.equal(b.a.mode(), 'setup');
  assert.deepEqual(await b.a.signIn(''), { ok: false, code: 'link' });
  b.world.now += 24 * 3600_000 + 1;
  assert.deepEqual(await b.a.setUp(late.token, OTHER), { ok: false, code: 'link' });
  assert.ok(world.now);
});

test('the root process stores nothing but a password', async () => {
  const file = settings({ setup: newSetup().setup });
  const text = readFileSync(file, 'utf8');
  for (const bad of [null, {}, 'x', { ...hash, n: 1 }, { ...hash, port: 1 }, { ...hash, salt: '../../etc/passwd' }]) assert.equal(savePassword(bad, file).ok, false);
  assert.equal(readFileSync(file, 'utf8'), text);
  assert.deepEqual(savePassword(await hashPassword(OTHER), file), { ok: true });
  const next = readPage(file)!;
  assert.deepEqual([next.port, next.setup], [8377, null]);
  assert.equal(statSync(file).mode & 0o007, 0);
  assert.equal(savePassword(hash, join(dir, 'missing.json')).ok, false, 'closed meanwhile');
});

test('the page that stays open: password instead of a link, and no idle limit', async () => {
  const file = settings();
  const start = (): Promise<Ui> => startUi({ configPath: join(dir, 'config.json'), port: 0, service: true, idleMs: 100, save: async () => ({ ok: true }), newest: async () => '0.0.1', update: async () => ({ ok: true }), page: { file, save: async (p) => savePassword(p, file) } });
  let ui = await start();
  const call = async (method: string, path: string, body?: unknown, session?: string, headers: Record<string, string> = {}) => {
    const r = await fetch(`http://127.0.0.1:${ui.port}${path}`, { method, headers: { ...(session ? { 'x-hostdog-session': session } : {}), ...(body ? { 'content-type': 'application/json' } : {}), ...headers }, ...(body ? { body: JSON.stringify(body) } : {}) });
    return { status: r.status, body: r.headers.get('content-type')!.includes('json') ? ((await r.json()) as Record<string, unknown>) : {} };
  };
  try {
    assert.deepEqual(await call('GET', '/api/state'), { status: 401, body: { error: 'not signed in', signIn: 'password' } });
    for (const p of ['/api/config', '/api/update', '/api/logout', '/api/password', '/api/account/login', '/api/inspect']) assert.equal((await call('POST', p, { password: OTHER, current: GOOD })).status, 401, p);
    assert.equal((await call('POST', '/api/login', { token: ui.token })).status, 401, 'links do not work here');
    assert.equal((await call('POST', '/api/login', { password: GOOD }, undefined, { origin: 'https://evil.example' })).status, 403);
    assert.deepEqual((await call('POST', '/api/login', { password: ['x'] })).body, { ok: false, code: 'wrong' });
    const { session } = (await call('POST', '/api/login', { password: GOOD })).body as { session: string };
    const state = await call('GET', '/api/state', undefined, session);
    assert.deepEqual([state.status, state.body['access']], [200, 'password']);
    assert.ok(!JSON.stringify(state.body).includes(hash.hash));

    await new Promise((r) => setTimeout(r, 300));
    assert.equal((await call('GET', '/')).status, 200, 'still open');
    ui.close();
    ui = await start();
    assert.equal((await call('GET', '/api/state', undefined, session)).status, 200, 'signed in after a restart');

    writeFileSync(file, JSON.stringify({ ...readPage(file), password: null }));
    assert.deepEqual((await call('GET', '/api/state', undefined, session)).body['signIn'], 'setup', 'a change in the terminal counts at once');
  } finally {
    ui.close();
  }
});

test('repeated wrong passwords raise an alert, but only when the page itself reported them', () => {
  const line = (unit: string | undefined, message = 'wrong password for the page, 1 in a row') =>
    parseJournalLine(JSON.stringify({ MESSAGE: message, _UID: '990', SYSLOG_IDENTIFIER: 'hostdog-ui', __REALTIME_TIMESTAMP: '5000', ...(unit ? { _SYSTEMD_UNIT: unit } : {}) }))!;
  const p = new AuthParser();
  assert.equal(p.parse(line('hostdog-ui.service'))[0]!.type, 'page.login_failed');
  assert.deepEqual([...p.parse(line(undefined)), ...p.parse(line('session-3.scope')), ...p.parse(line('hostdog-ui.service', 'the page is open'))], []);
  const seen = new Map<string, number>();
  const engine = new Engine(loadRules(BUILTIN_RULES, '', []), { get: (k) => seen.get(k), set: (k, ts) => void seen.set(k, ts) });
  const alerts = Array.from({ length: 9 }, (_, i) => engine.process({ ts: i * 1000, type: 'page.login_failed', fields: { message: 'x' } }).map((a) => a.ruleId));
  assert.deepEqual(alerts.map((x) => x.length), [0, 0, 0, 0, 1, 0, 0, 0, 0]);
  assert.deepEqual(alerts[4], ['page-password-guessing']);
});
