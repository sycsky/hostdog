import assert from 'node:assert/strict';
import { test } from 'node:test';
import { AuthParser, parseJournalLine } from '../src/collectors/journal.ts';

const parse = (message: string, tag = 'sshd', uid = 0, p = new AuthParser()) => p.parse({ tag, uid, message, ts: 1 });

test('parses failed and accepted SSH logins', () => {
  assert.deepEqual(parse('Failed password for root from 203.0.113.5 port 4242 ssh2')[0], {
    ts: 1, type: 'ssh.failed', fields: { user: 'root', ip: '203.0.113.5', method: 'password', validUser: true },
  });
  assert.deepEqual(parse('Failed password for invalid user admin from 2001:db8::1 port 4242 ssh2')[0]!.fields,
    { user: 'admin', ip: '2001:db8::1', method: 'password', validUser: false });
  assert.deepEqual(parse('Accepted publickey for dev from 203.0.113.5 port 22 ssh2: ED25519 SHA256:abc', 'sshd-session')[0]!.fields,
    { user: 'dev', ip: '203.0.113.5', method: 'publickey' });
});

test('a username cannot smuggle in a different source address', () => {
  for (const user of ['x from 198.51.100.1 port 1 ssh2', 'x from 198.51.100.1 port 1 ssh2: y']) {
    const [e] = parse(`Failed password for invalid user ${user} from 203.0.113.9 port 555 ssh2`);
    assert.equal(e!.fields['ip'], '203.0.113.9');
    assert.equal(e!.fields['user'], user);
  }
  const [c] = parse('Connection closed by invalid user a 198.51.100.1 port 9 203.0.113.9 port 555 [preauth]');
  assert.equal(c!.fields['ip'], '203.0.113.9');
});

test('key-only servers: a dropped connection counts as one failure, never twice', () => {
  const p = new AuthParser();
  assert.equal(parse('Connection closed by authenticating user root 203.0.113.5 port 10 [preauth]', 'sshd', 0, p).length, 1);
  assert.equal(parse('Failed password for root from 203.0.113.5 port 11 ssh2', 'sshd', 0, p).length, 1);
  assert.equal(parse('Connection closed by authenticating user root 203.0.113.5 port 11 [preauth]', 'sshd', 0, p).length, 0);
});

test('SSH results logged by a non-root process are reported as forged', () => {
  assert.equal(parse('Accepted password for root from 203.0.113.5 port 1 ssh2', 'sshd', 1001)[0]!.type, 'log.forged');
  const noUid = new AuthParser().parse({ tag: 'sshd', uid: undefined, message: 'Accepted password for root from 203.0.113.5 port 1 ssh2', ts: 1 });
  assert.equal(noUid[0]!.type, 'log.forged');
  // Written by the unprivileged half of sshd on every normal logout.
  assert.deepEqual(parse('Disconnected from user dev 203.0.113.5 port 1', 'sshd', 1001), []);
});

test('parses sudo, PAM and account messages', () => {
  assert.deepEqual(parse('     dev : TTY=pts/0 ; PWD=/home/dev ; USER=root ; COMMAND=/usr/bin/id -u', 'sudo', 1001)[0]!.fields,
    { user: 'dev', target: 'root', tty: 'pts/0', cwd: '/home/dev', command: '/usr/bin/id -u' });
  assert.equal(parse('bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh', 'sudo', 1002)[0]!.type, 'priv.denied');
  assert.deepEqual(parse('pam_unix(sudo:auth): authentication failure; logname= uid=1001 euid=0 tty=/dev/pts/0 ruser=dev rhost=  user=dev', 'sudo', 1001)[0]!.fields,
    { tool: 'sudo', user: 'dev', reason: 'authentication failure' });
  assert.deepEqual(parse('new user: name=eve, UID=1005, GID=1005, home=/home/eve, shell=/bin/bash, from=none', 'useradd')[0]!.fields, { user: 'eve', newUid: 1005 });
  assert.deepEqual(parse("add 'eve' to group 'sudo'", 'usermod')[0]!.fields, { user: 'eve', group: 'sudo' });
  assert.deepEqual(parse("add 'eve' to group 'sudo'", 'usermod', 1005), []);
});

test('decodes journald messages stored as bytes', () => {
  const r = parseJournalLine(JSON.stringify({ MESSAGE: [...Buffer.from('hi\u0001')], _UID: '0', SYSLOG_IDENTIFIER: 'sshd', __REALTIME_TIMESTAMP: '5000', __CURSOR: 'c' }));
  assert.deepEqual(r, { tag: 'sshd', uid: 0, message: 'hi\u0001', ts: 5, cursor: 'c' });
  assert.equal(parseJournalLine('not json'), undefined);
});
