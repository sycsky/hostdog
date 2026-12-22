import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { gzipSync } from 'node:zlib';
import { defaultConfig } from '../src/config.ts';
import { Daemon } from '../src/daemon.ts';
import { Store } from '../src/store.ts';
import { download, latestRelease, newer, placeOf, unpack, updateGlobal, versionAt, type Get } from '../src/update.ts';

const temp = async (fn: (dir: string) => unknown) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'hostdog-')));
  try {
    await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

type Entry = [name: string, text: string, o?: { type?: string; mode?: string; size?: string }];
function tgz(entries: Entry[]): Buffer {
  const blocks = entries.flatMap(([name, text, o = {}]) => {
    const head = Buffer.alloc(512);
    head.write(name, 0);
    head.write(o.mode ?? '000644 ', 100);
    head.write(o.size ?? Buffer.byteLength(text).toString(8).padStart(11, '0'), 124);
    head.write(o.type ?? '0', 156);
    head.write('ustar', 257);
    const body = Buffer.alloc(Math.ceil(Buffer.byteLength(text) / 512) * 512);
    body.write(text);
    return [head, body];
  });
  return gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)]));
}
const pkg = (version: string, cli = `console.log('${version}')`, more: object = {}): Buffer =>
  tgz([['package/package.json', JSON.stringify({ name: 'hostdog', version, type: 'module', bin: { hostdog: 'dist/cli.js' }, ...more })], ['package/dist/cli.js', cli, { mode: '000755 ' }]]);

/** npm's answers for one version. `edit` changes the provenance statement. */
function registry(version: string, file: Buffer, o: { edit?: (s: any) => void; none?: boolean; sent?: Buffer; node?: string } = {}): { by: Get; seen: string[] } {
  const digest = createHash('sha512').update(file).digest();
  const s = {
    subject: [{ name: `pkg:npm/hostdog@${version}`, digest: { sha512: digest.toString('hex') } }],
    predicate: {
      buildDefinition: { externalParameters: { workflow: { ref: `refs/tags/v${version}`, repository: 'https://github.com/sycsky/hostdog', path: '.github/workflows/publish.yml' } } },
      runDetails: { builder: { id: 'https://github.com/actions/runner/github-hosted' } },
    },
  };
  o.edit?.(s);
  const answers: Record<string, Buffer | object> = {
    '/hostdog/latest': { version, engines: { node: o.node ?? '>=22.13.0' }, dist: { tarball: `https://registry.npmjs.org/hostdog/-/hostdog-${version}.tgz`, integrity: `sha512-${digest.toString('base64')}` } },
    [`/-/npm/v1/attestations/hostdog@${version}`]: { attestations: o.none ? [] : [{ predicateType: 'https://slsa.dev/provenance/v1', bundle: { dsseEnvelope: { payload: Buffer.from(JSON.stringify(s)).toString('base64') } } }] },
    [`/hostdog/-/hostdog-${version}.tgz`]: o.sent ?? file,
  };
  const seen: string[] = [];
  return {
    seen,
    by: async (url) => {
      const path = url.replace('https://registry.npmjs.org', '');
      seen.push(path);
      const a = answers[path];
      if (!a) throw new Error(`unexpected request: ${url}`);
      return Buffer.isBuffer(a) ? a : Buffer.from(JSON.stringify(a));
    },
  };
}

test('versions are compared as numbers', () => {
  assert.ok(newer('0.10.0', '0.9.9') && newer('1.0.0', '0.99.99') && newer('0.1.2', '0.1.1'));
  assert.ok(!newer('0.1.1', '0.1.1') && !newer('0.1.0', '0.1.1') && !newer('0.9.0', '0.10.0'));
});

test('only a package that the public repository built is downloaded', async () => {
  const file = pkg('9.0.0');
  const good = registry('9.0.0', file);
  assert.deepEqual(await download(await latestRelease(good.by), good.by), file);
  const workflow = (s: any) => s.predicate.buildDefinition.externalParameters.workflow;
  const bad: Array<[string, Parameters<typeof registry>[2]]> = [
    ['uploaded by hand', { none: true }],
    ['another repository', { edit: (s) => (workflow(s).repository = 'https://github.com/evil/hostdog') }],
    ['another workflow', { edit: (s) => (workflow(s).path = '.github/workflows/ci.yml') }],
    ['a branch', { edit: (s) => (workflow(s).ref = 'refs/heads/main') }],
    ['another version', { edit: (s) => (s.subject[0].name = 'pkg:npm/hostdog@8.0.0') }],
    ['another file', { edit: (s) => (s.subject[0].digest.sha512 = '00') }],
    ['a private runner', { edit: (s) => (s.predicate.runDetails.builder.id = 'https://github.com/actions/runner/self-hosted') }],
    ['an empty statement', { edit: (s) => delete s.predicate }],
  ];
  for (const [what, o] of bad) {
    const r = registry('9.0.0', file, o);
    await assert.rejects(async () => download(await latestRelease(r.by), r.by), /cannot be shown to come from/, what);
    assert.ok(!r.seen.some((x) => x.endsWith('.tgz')), what);
  }
  const damaged = registry('9.0.0', file, { sent: pkg('9.0.1') });
  await assert.rejects(async () => download(await latestRelease(damaged.by), damaged.by), /checksum is wrong/);
  const future = registry('9.0.0', file, { node: '>=99.0.0' });
  await assert.rejects(async () => download(await latestRelease(future.by), future.by), /needs Node\.js 99\.0\.0/);
});

test('unusual answers about the newest version are refused', async () => {
  const answer = (m: object): Get => async () => Buffer.from(JSON.stringify(m));
  const integrity = `sha512-${Buffer.alloc(64).toString('base64')}`;
  for (const m of [{}, { version: '1.0.0-beta' }, { version: '1.0.0/../x' }, { version: '1.0.0', dist: { tarball: 'https://evil.example/hostdog-1.0.0.tgz', integrity } }, { version: '1.0.0', dist: { tarball: 'https://registry.npmjs.org/hostdog/-/hostdog-1.0.0.tgz', integrity: 'sha1-x' } }])
    await assert.rejects(latestRelease(answer(m)), /unusual/, JSON.stringify(m));
});

test('unpacking writes plain files inside the directory and nothing else', () =>
  temp((dir) => {
    unpack(tgz([['package/a.js', 'x'.repeat(600)], ['package/d/e.sh', 'y', { mode: '000755 ' }]]), join(dir, 'ok'));
    assert.equal(readFileSync(join(dir, 'ok/a.js'), 'utf8').length, 600);
    assert.deepEqual([statSync(join(dir, 'ok/a.js')).mode & 0o777, statSync(join(dir, 'ok/d/e.sh')).mode & 0o777], [0o644, 0o755]);
    const bad: Entry[][] = [
      [['package/../../x', '']], [['/etc/x', '']], [['package/./x', '']], [['package//x', '']], [['package/.npmrc', '']], [['x', '']],
      [['package/l', '', { type: '2' }]], [['package/l', '', { type: '1' }]], [['package/p', '27 path=package/../../x\n', { type: 'x' }]],
      [['package/a', '1'], ['package/a', '2']], [['package/a', 'x', { size: '77777777777' }]], [['package/a', 'x', { size: 'zz' }]],
    ];
    bad.forEach((entries, i) => assert.throws(() => unpack(tgz(entries), join(dir, `bad${i}`)), JSON.stringify(entries)));
    assert.throws(() => unpack(gzipSync(Buffer.alloc(80 * 1024 * 1024)), join(dir, 'bomb')));
    assert.deepEqual(readdirSync(dir).filter((x) => !/^(ok|bad\d+)$/.test(x)), []);
  }));

test('a copy in the global npm directory is replaced, or left alone if anything is wrong', () =>
  temp(async (dir) => {
    const root = join(dir, 'lib/node_modules/hostdog');
    mkdirSync(join(dir, 'lib/node_modules'), { recursive: true });
    mkdirSync(join(dir, 'bin'));
    unpack(pkg('1.0.0'), root);
    symlinkSync('../lib/node_modules/hostdog/dist/cli.js', join(dir, 'bin/hostdog'));
    const says = () => execFileSync(process.execPath, [join(dir, 'bin/hostdog')], { encoding: 'utf8' }).trim();
    const left = () => readdirSync(join(dir, 'lib/node_modules'));
    assert.equal(placeOf(root).mode, 'global');
    assert.ok(placeOf(root).can);

    for (const [file, why] of [
      [pkg('2.0.0', 'throw new Error("broken")'), /broken/], [pkg('2.0.0', 'console.log("1.9.0")'), /does not start/], [pkg('3.0.0'), /expected version/],
      [pkg('2.0.0', undefined, { dependencies: { x: '1' } }), /needs other packages/], [pkg('2.0.0', undefined, { name: 'other' }), /expected version/],
    ] as const) {
      await assert.rejects(updateGlobal(root, registry('2.0.0', file).by), why);
      assert.equal(says(), '1.0.0');
      assert.deepEqual(left(), ['hostdog']);
    }
    await assert.rejects(updateGlobal(root, registry('0.9.0', pkg('0.9.0')).by), /already the newest/);

    assert.equal(await updateGlobal(root, registry('2.0.0', pkg('2.0.0')).by), '2.0.0');
    assert.equal(says(), '2.0.0');
    assert.equal(versionAt(root), '2.0.0');
    assert.deepEqual(left(), ['hostdog']);
  }));

test('other kinds of installation are left to their own tools', () =>
  temp((dir) => {
    const at = (path: string) => (mkdirSync(join(dir, path), { recursive: true }), placeOf(join(dir, path)));
    assert.deepEqual(at('_npx/abc/node_modules/hostdog'), { mode: 'npx', can: false, command: 'npx hostdog@latest' });
    assert.equal(at('work/hostdog').mode, 'source');
    assert.equal(at('project/node_modules/hostdog').mode, 'other');
    assert.equal(at('.pnpm/hostdog@1.0.0/node_modules/hostdog').can, false);
  }));

test('the digest mentions a newer version, unless looking for one is switched off', () =>
  temp(async (dir) => {
    const off = { enabled: false };
    const base = defaultConfig();
    const make = async (updateCheck: boolean, version: string) => {
      let asked = 0;
      const store = new Store(':memory:');
      const cfg = { ...base, lang: 'en' as const, digestHour: null, updateCheck, collectors: { journal: off, process: { ...base.collectors.process, ...off }, network: { ...base.collectors.network, ...off }, files: { ...base.collectors.files, ...off } } };
      const daemon = new Daemon(cfg, dir, store, { send: async () => {}, newest: async () => (asked++, version) });
      daemon.start();
      await new Promise((r) => setTimeout(r, 30));
      const { text } = daemon.digest();
      await daemon.stop();
      store.close();
      return { asked, text };
    };
    assert.match((await make(true, '99.0.0')).text, /hostdog 99\.0\.0 is available/);
    assert.doesNotMatch((await make(true, '0.0.1')).text, /available/);
    assert.equal((await make(false, '99.0.0')).asked, 0);
  }));
