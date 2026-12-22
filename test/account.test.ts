import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { Login, LoginError, readAccount, signInLink, signOut } from '../src/agents/account.ts';
import { agentEnv } from '../src/agents/runner.ts';
import { defaultConfig, parseConfig } from '../src/config.ts';

/** Behaves like "claude auth": same output, same exit codes, and one JSON file as its credentials. */
const FAKE = `#!${process.execPath}
const fs = require('fs'), file = process.env.HOME + '/account.json';
const [, , , what, flag] = process.argv;
fs.appendFileSync(process.env.HOME + '/env.log', JSON.stringify({ what, flag, env: process.env, cwd: process.cwd() }) + '\\n');
if (what === 'status') {
  const on = fs.existsSync(file);
  console.log(JSON.stringify(on ? { loggedIn: true, authMethod: 'claude.ai', email: 'me@example.com\\u001b[31m', subscriptionType: 'max' } : { loggedIn: false, authMethod: 'none' }));
  process.exit(on ? 0 : 1);
}
if (what === 'logout') { fs.rmSync(file, { force: true }); process.exit(0); }
process.stdout.write('Opening browser to sign in…\\nIf the browser didn\\'t open, visit:\\nhttps://claude.ai/oauth/auth');
setTimeout(() => process.stdout.write('orize?code=true&state=abc\\nPaste code here if prompted > '), 50);
let buf = '';
process.stdin.on('data', (d) => {
  buf += d;
  if (!buf.includes('\\n')) return;
  const code = buf.trim(); buf = '';
  if (!code.includes('#')) return console.error("That doesn't look like the full code.");
  if (!code.startsWith('good')) { console.error("Couldn't log in: That code wasn't accepted."); process.exit(1); }
  fs.writeFileSync(file, '{}'); process.exit(0);
});
`;

let dir: string;
let claude: string;
before(() => {
  dir = mkdtempSync(join(tmpdir(), 'hostdog-'));
  claude = join(dir, 'claude');
  writeFileSync(claude, FAKE);
  chmodSync(claude, 0o700);
});
after(() => rmSync(dir, { recursive: true }));

const refused = async (p: Promise<unknown>): Promise<LoginError> => {
  try {
    await p;
  } catch (e) {
    assert.ok(e instanceof LoginError, String(e));
    return e;
  }
  throw new assert.AssertionError({ message: 'expected a refusal' });
};

test('sign in, read the account, sign out', async () => {
  const state = join(dir, 'a');
  assert.deepEqual(await readAccount(claude, state), { signedIn: false, email: '', plan: '', expires: null });
  const login = new Login();
  assert.equal(await login.start(claude, 'claudeai', state), 'https://claude.ai/oauth/authorize?code=true&state=abc', 'waits for the whole link');
  await login.submit('  good-code#state\n');
  const account = await readAccount(claude, state);
  assert.equal(account?.signedIn, true);
  assert.equal(account?.plan, 'max');
  assert.ok(!account!.email.includes('\u001b'));
  assert.match((await refused(login.submit('good-code#state'))).message, /expired/);
  await signOut(claude, state);
  assert.equal((await readAccount(claude, state))?.signedIn, false);
});

test('an incomplete code can be corrected, a refused one needs a new link', async () => {
  const state = join(dir, 'b');
  const login = new Login();
  await login.start(claude, 'claudeai', state);
  for (const bad of ['', 'short', 'two words#x', 'line\nbreak#xx']) assert.equal((await refused(login.submit(bad))).retry, true, bad);
  const partial = await refused(login.submit('good-but-cut-off'));
  assert.equal(partial.retry, true);
  assert.match(partial.message, /full code/);
  const wrong = await refused(login.submit('wrong-code#state'));
  assert.equal(wrong.retry, false);
  assert.match(wrong.message, /wasn't accepted/);
  assert.match((await refused(login.submit('good-code#state'))).message, /expired/);
});

test('starting again or closing ends the earlier sign-in', async () => {
  const login = new Login();
  const state = join(dir, 'c');
  const first = login.start(claude, 'claudeai', state).catch((e: Error) => e.message);
  await login.start(claude, 'console', state);
  assert.equal(await first, 'cancelled');
  await login.submit('good-code#state');
  await login.start(claude, 'claudeai', state);
  login.cancel();
  assert.match((await refused(login.submit('good-code#state'))).message, /expired/);
});

test('Claude Code gets a private home and none of our environment', async () => {
  const state = join(dir, 'd');
  process.env['HOSTDOG_SECRET_FOR_TEST'] = 'x';
  await readAccount(claude, state);
  delete process.env['HOSTDOG_SECRET_FOR_TEST'];
  const { env, cwd } = JSON.parse(readFileSync(join(state, 'agent', 'env.log'), 'utf8')) as { env: Record<string, string>; cwd: string };
  assert.equal(env['HOME'], join(state, 'agent'));
  assert.equal(cwd, join(state, 'agent', 'empty'));
  assert.ok(!('HOSTDOG_SECRET_FOR_TEST' in env) && !('USER' in env));
});

test('a program that others could replace is not started', async () => {
  chmodSync(claude, 0o777);
  try {
    await assert.rejects(new Login().start(claude, 'claudeai', join(dir, 'e')), /writable by everyone/);
    await assert.rejects(readAccount(claude, join(dir, 'e')), /writable by everyone/);
  } finally {
    chmodSync(claude, 0o700);
  }
});

test('only links to Anthropic are passed on', () => {
  assert.equal(signInLink('visit: https://platform.claude.com/oauth/authorize?x=1\n'), 'https://platform.claude.com/oauth/authorize?x=1');
  assert.equal(signInLink('visit: https://claude.ai/oauth/auth'), undefined);
  for (const bad of ['https://claude.ai.evil.example/x\n', 'https://evilclaude.ai/\n', 'https://claude.ai@evil.example/\n']) assert.throws(() => signInLink(bad), /unexpected sign-in address/, bad);
});

test('with an account, a stored API key is not used', () => {
  const env = { ANTHROPIC_API_KEY: 'k', CLAUDE_CODE_OAUTH_TOKEN: 't', HTTPS_PROXY: 'p' };
  const agent = { ...defaultConfig().agent, backend: 'claude' as const, path: '/usr/bin/claude', env };
  assert.deepEqual(agentEnv(agent), env, 'files written before this setting existed keep working');
  assert.deepEqual(agentEnv({ ...agent, auth: 'account' }), { HTTPS_PROXY: 'p' });
  assert.deepEqual(agentEnv({ ...agent, backend: 'pi', auth: 'account' }), env);
  assert.throws(() => parseConfig({ agent: { auth: 'cookie' } }), /agent\.auth/);
});
