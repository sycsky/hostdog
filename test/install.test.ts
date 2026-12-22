import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { defaultConfig } from '../src/config.ts';
import { installFiles, unitFile, writeConfigFile } from '../src/install.ts';

const temp = (fn: (dir: string) => void) => {
  const dir = mkdtempSync(join(tmpdir(), 'hostdog-'));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

/** A stand-in package, so the test does not depend on a build. */
function fakePackage(dir: string): string {
  const src = join(dir, 'pkg');
  mkdirSync(join(src, 'dist'), { recursive: true });
  writeFileSync(join(src, 'package.json'), '{"type":"module"}', { mode: 0o666 });
  writeFileSync(join(src, 'dist', 'cli.js'), 'console.log("ok")', { mode: 0o777 });
  return src;
}

test('installs a private copy that others cannot write to, and replaces it on upgrade', () => {
  temp((dir) => {
    const src = fakePackage(dir);
    mkdirSync(join(dir, 'root', 'opt'), { recursive: true });
    const node = installFiles(join(dir, 'root'), src, { path: process.execPath, copy: true });
    assert.equal(node, '/opt/hostdog/bin/node');
    const target = join(dir, 'root', 'opt', 'hostdog');
    for (const f of ['', 'dist/cli.js', 'package.json', 'bin/node']) assert.equal(statSync(join(target, f)).mode & 0o022, 0, f);
    assert.equal(execFileSync(join(target, 'bin/node'), [join(target, 'dist/cli.js')], { encoding: 'utf8' }).trim(), 'ok');
    writeFileSync(join(src, 'dist', 'cli.js'), 'console.log("v2")');
    installFiles(join(dir, 'root'), src, { path: process.execPath, copy: true });
    assert.equal(execFileSync(process.execPath, [join(target, 'dist/cli.js')], { encoding: 'utf8' }).trim(), 'v2');
    assert.ok(!existsSync(`${target}.old`) && !existsSync(`${target}.new`));
  });
});

test('a broken or odd package never replaces a working one', () => {
  temp((dir) => {
    const src = fakePackage(dir);
    const node = { path: process.execPath, copy: false };
    installFiles(join(dir, 'root'), src, node);
    writeFileSync(join(src, 'dist', 'cli.js'), 'syntax error here');
    assert.throws(() => installFiles(join(dir, 'root'), src, node));
    writeFileSync(join(src, 'dist', 'cli.js'), 'console.log("ok")');
    symlinkSync('/etc/passwd', join(src, 'dist', 'x.js'));
    assert.throws(() => installFiles(join(dir, 'root'), src, node), /symbolic link/);
    assert.equal(execFileSync(process.execPath, [join(dir, 'root/opt/hostdog/dist/cli.js')], { encoding: 'utf8' }).trim(), 'ok');
  });
});

test('the configuration file is not readable by others', () => {
  temp((dir) => {
    const f = join(dir, 'etc', 'config.json');
    writeConfigFile(defaultConfig(), f);
    assert.equal(statSync(f).mode & 0o777, 0o640);
    assert.equal(statSync(join(dir, 'etc')).mode & 0o007, 0);
  });
});

test('systemd accepts the unit', { skip: spawnSync('systemd-analyze', ['--version']).status === 0 ? false : 'systemd-analyze not found' }, () => {
  temp((dir) => {
    const f = join(dir, 'hostdog.service');
    // Point at a file that exists here; the real path only exists after installation.
    writeFileSync(f, unitFile('/usr/bin/env').replace('Documentation=', 'Documentation=https://example.com '));
    const r = spawnSync('systemd-analyze', ['verify', '--man=no', f], { encoding: 'utf8' });
    const about = (r.stderr + r.stdout).split('\n').filter((l) => l.includes('hostdog.service'));
    assert.deepEqual(about, []);
  });
});
