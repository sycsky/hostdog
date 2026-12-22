import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { defaultConfig } from '../src/config.ts';
import { installFiles, PAGE_UNIT_PATH, pageUnitFile, refuseOlder, replaceFiles, unitFile, UNIT_PATH, writeConfigFile } from '../src/install.ts';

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

test('an upgrade that does not start is undone', () => {
  temp((dir) => {
    const src = fakePackage(dir);
    const root = join(dir, 'root');
    const node = { path: process.execPath, copy: false };
    const program = join(root, 'opt/hostdog/dist/cli.js');
    mkdirSync(join(root, 'etc/systemd/system'), { recursive: true });
    replaceFiles(() => {}, root, src, node);
    assert.ok(!existsSync(join(root, PAGE_UNIT_PATH)), 'the page stays closed unless someone asked for it');
    writeFileSync(join(root, UNIT_PATH), 'old unit');
    writeFileSync(join(root, PAGE_UNIT_PATH), 'old page unit');
    writeFileSync(join(src, 'dist', 'cli.js'), 'console.log("v2")');
    const seen: string[] = [];
    const restart = () => {
      seen.push(readFileSync(program, 'utf8'));
      if (seen.at(-1)!.includes('v2')) throw new Error('did not stay up');
    };
    assert.throws(() => replaceFiles(restart, root, src, node), /did not stay up; the previous version is running again/);
    assert.deepEqual(seen, ['console.log("v2")', 'console.log("ok")']);
    assert.equal(readFileSync(join(root, UNIT_PATH), 'utf8'), 'old unit');
    assert.equal(readFileSync(join(root, PAGE_UNIT_PATH), 'utf8'), 'old page unit');
    replaceFiles(() => {}, root, src, node);
    assert.equal(readFileSync(join(root, PAGE_UNIT_PATH), 'utf8'), pageUnitFile(process.execPath));
    assert.match(readFileSync(program, 'utf8'), /v2/);
    assert.ok(!existsSync(join(root, 'opt/hostdog.old')) && !existsSync(join(root, 'opt/hostdog.new')));
  });
});

test('an old copy of the command does not replace a newer service', () => {
  temp((dir) => {
    const at = (path: string, version: string) => {
      mkdirSync(join(dir, path), { recursive: true });
      writeFileSync(join(dir, path, 'package.json'), JSON.stringify({ version }));
    };
    at('pkg', '0.9.0');
    refuseOlder(dir, join(dir, 'pkg'));
    at('opt/hostdog', '0.10.0');
    assert.throws(() => refuseOlder(dir, join(dir, 'pkg')), /newer \(0\.10\.0\)/);
    at('pkg', '0.10.0');
    refuseOlder(dir, join(dir, 'pkg'));
  });
});

test('the configuration file is not readable by others', () => {
  temp((dir) => {
    const f = join(dir, 'etc', 'config.json');
    writeConfigFile(defaultConfig(), f);
    assert.equal(statSync(f).mode & 0o777, 0o640);
    const umask = process.umask(0o077);
    writeConfigFile(defaultConfig(), f);
    process.umask(umask);
    assert.equal(statSync(f).mode & 0o777, 0o640, 'the service has to read it, whatever the umask');
    assert.equal(statSync(join(dir, 'etc')).mode & 0o007, 0);
  });
});

test('systemd accepts the units', { skip: spawnSync('systemd-analyze', ['--version']).status === 0 ? false : 'systemd-analyze not found' }, () => {
  temp((dir) => {
    for (const [name, text] of [['hostdog.service', unitFile('/usr/bin/env')], ['hostdog-ui.service', pageUnitFile('/usr/bin/env')]] as const) {
      const f = join(dir, name);
      // Point at a file that exists here; the real path only exists after installation.
      writeFileSync(f, text.replace('Documentation=', 'Documentation=https://example.com '));
      const r = spawnSync('systemd-analyze', ['verify', '--man=no', f], { encoding: 'utf8' });
      assert.deepEqual((r.stderr + r.stdout).split('\n').filter((l) => l.includes(name)), []);
    }
  });
});
