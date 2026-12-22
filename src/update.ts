import { execFile } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { accessSync, constants, existsSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { promisify } from 'node:util';
import { gunzipSync } from 'node:zlib';
import { INSTALL_DIR, PACKAGE_ROOT } from './config.ts';

const REGISTRY = 'https://registry.npmjs.org';
const REPOSITORY = 'https://github.com/sycsky/hostdog';
const WORKFLOW = '.github/workflows/publish.yml';
const MAX_PACKED = 20 * 1024 * 1024;
const MAX_UNPACKED = 60 * 1024 * 1024;
const VERSION = /^\d{1,6}\.\d{1,6}\.\d{1,6}$/;

export interface Release {
  version: string;
  tarball: string;
  /** As npm states it: "sha512-<base64>". */
  integrity: string;
  /** Oldest Node.js version it runs on. */
  node: string;
}

/** True when version `a` is newer than `b`. */
export function newer(a: string, b: string): boolean {
  const [x, y] = [a, b].map((v) => v.split('.').map((n) => parseInt(n, 10) || 0)) as [number[], number[]];
  for (let i = 0; i < 3; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) > (y[i] ?? 0);
  return false;
}

export const versionAt = (root: string): string | undefined => {
  try {
    return String((JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { version?: unknown }).version);
  } catch {
    return undefined;
  }
};

export type Get = (url: string, timeoutMs: number, maxBytes: number) => Promise<Buffer>;

const get: Get = async (url, timeoutMs, maxBytes) => {
  let res: Response;
  try {
    res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs), redirect: 'error' });
  } catch (e) {
    const cause = (e as { cause?: { code?: string } }).cause?.code;
    throw new Error(`cannot reach ${new URL(url).host}${cause ? ` (${cause})` : ''}`);
  }
  if (!res.ok) throw new Error(`${new URL(url).host} answered ${res.status}`);
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const c of res.body as unknown as AsyncIterable<Uint8Array>) {
    size += c.length;
    if (size > maxBytes) throw new Error(`the answer from ${new URL(url).host} is too large`);
    chunks.push(c);
  }
  return Buffer.concat(chunks);
};

const getJson = async (path: string, by: Get): Promise<unknown> => JSON.parse((await by(REGISTRY + path, 15_000, 4 * 1024 * 1024)).toString('utf8'));

/** The version npm installs by default. */
export async function latestRelease(by: Get = get): Promise<Release> {
  const m = (await getJson('/hostdog/latest', by)) as { version?: unknown; engines?: { node?: unknown }; dist?: { tarball?: unknown; integrity?: unknown } };
  const version = String(m.version);
  const tarball = String(m.dist?.tarball);
  const integrity = String(m.dist?.integrity);
  if (!VERSION.test(version)) throw new Error(`npm names an unusual version: ${version.slice(0, 40)}`);
  if (tarball !== `${REGISTRY}/hostdog/-/hostdog-${version}.tgz` || !/^sha512-[A-Za-z0-9+/]{86}==$/.test(integrity)) throw new Error('npm gave an unusual answer');
  return { version, tarball, integrity, node: /^>=(\d+\.\d+\.\d+)$/.exec(String(m.engines?.node))?.[1] ?? '0.0.0' };
}

/**
 * npm checks the signature of a provenance statement before it accepts a version. So what the statement says
 * tells a version built from the public repository from one uploaded with a stolen npm login.
 */
async function checkProvenance(r: Release, by: Get): Promise<void> {
  const { attestations } = (await getJson(`/-/npm/v1/attestations/hostdog@${r.version}`, by)) as {
    attestations: Array<{ predicateType: string; bundle: { dsseEnvelope: { payload: string } } }>;
  };
  const found = attestations.find((a) => a.predicateType === 'https://slsa.dev/provenance/v1');
  if (!found) throw new Error('no provenance statement');
  const s = JSON.parse(Buffer.from(found.bundle.dsseEnvelope.payload, 'base64').toString('utf8')) as {
    subject: Array<{ name: string; digest: { sha512: string } }>;
    predicate: { buildDefinition: { externalParameters: { workflow: { ref: string; repository: string; path: string } } }; runDetails: { builder: { id: string } } };
  };
  const { workflow } = s.predicate.buildDefinition.externalParameters;
  const wrong =
    s.subject.length !== 1 || s.subject[0]!.name !== `pkg:npm/hostdog@${r.version}` ||
    s.subject[0]!.digest.sha512 !== Buffer.from(r.integrity.slice(7), 'base64').toString('hex') ||
    workflow.repository !== REPOSITORY || workflow.path !== WORKFLOW || workflow.ref !== `refs/tags/v${r.version}` ||
    s.predicate.runDetails.builder.id !== 'https://github.com/actions/runner/github-hosted';
  if (wrong) throw new Error('the provenance statement does not match');
}

/** Downloads a release and makes sure that it is what the public repository built. */
export async function download(r: Release, by: Get = get): Promise<Buffer> {
  if (newer(r.node, process.versions.node)) throw new Error(`hostdog ${r.version} needs Node.js ${r.node} or later, and this is ${process.versions.node}`);
  try {
    await checkProvenance(r, by);
  } catch (e) {
    throw new Error(`hostdog ${r.version} was not installed, because it cannot be shown to come from ${REPOSITORY}: ${(e as Error).message}`);
  }
  const tgz = await by(r.tarball, 120_000, MAX_PACKED);
  if (`sha512-${createHash('sha512').update(tgz).digest('base64')}` !== r.integrity) throw new Error('the download is damaged: its checksum is wrong');
  return tgz;
}

/** Unpacks an npm package into a new directory. Plain files only: no links, no odd names, nothing outside. */
export function unpack(tgz: Buffer, dir: string): void {
  const tar = gunzipSync(tgz, { maxOutputLength: MAX_UNPACKED });
  mkdirSync(dir, { mode: 0o755 });
  const text = (at: number, length: number): string => tar.toString('utf8', at, at + length).replace(/\0.*$/s, '');
  for (let at = 0; at + 512 <= tar.length && tar[at] !== 0; ) {
    const name = [text(at + 345, 155), text(at, 100)].filter(Boolean).join('/');
    const size = parseInt(text(at + 124, 12).trim(), 8);
    const type = text(at + 156, 1) || '0';
    const parts = name.split('/');
    if (type !== '0' || parts.length < 2 || parts.some((p) => !/^[\w@-][\w.@-]*$/.test(p))) throw new Error(`unexpected entry in the package: ${JSON.stringify(name.slice(0, 100))}`);
    if (!Number.isSafeInteger(size) || at + 512 + size > tar.length) throw new Error('the package is damaged');
    const file = join(dir, ...parts.slice(1));
    mkdirSync(dirname(file), { recursive: true, mode: 0o755 });
    writeFileSync(file, tar.subarray(at + 512, at + 512 + size), { flag: 'wx', mode: parseInt(text(at + 100, 8).trim(), 8) & 0o100 ? 0o755 : 0o644 });
    at += 512 + Math.ceil(size / 512) * 512;
  }
}

export interface Place {
  /** How this copy got here. "service": the installed one in /opt/hostdog. */
  mode: 'service' | 'global' | 'npx' | 'source' | 'other';
  /** Whether hostdog can replace it by itself. */
  can: boolean;
  /** For doing it by hand. */
  command: string;
}

export function placeOf(root = PACKAGE_ROOT): Place {
  const real = realpathSync(root);
  if (real === INSTALL_DIR) return { mode: 'service', can: true, command: 'hostdog upgrade' };
  if (real.includes('/_npx/')) return { mode: 'npx', can: false, command: 'npx hostdog@latest' };
  const modules = dirname(real);
  if (basename(modules) !== 'node_modules') return { mode: 'source', can: false, command: 'git pull && npm ci && npm run build' };
  // npm's global directory. Others, such as pnpm's, share files between packages and are left alone.
  if (basename(dirname(modules)) !== 'lib') return { mode: 'other', can: false, command: 'npm install -g hostdog@latest' };
  try {
    accessSync(modules, constants.W_OK);
    accessSync(real, constants.W_OK);
    return { mode: 'global', can: true, command: 'npm install -g hostdog@latest' };
  } catch {
    return { mode: 'global', can: false, command: 'sudo npm install -g hostdog@latest' };
  }
}

const run = promisify(execFile);

/** Makes sure that an unpacked version is the expected one, is self-contained, and starts. */
async function tryOut(dir: string, version: string): Promise<void> {
  const p = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) as { name?: unknown; version?: unknown; bin?: { hostdog?: unknown }; dependencies?: object };
  if (p.name !== 'hostdog' || p.version !== version || p.bin?.hostdog !== 'dist/cli.js') throw new Error('the package does not hold the expected version');
  if (Object.keys(p.dependencies ?? {}).length) throw new Error('this version needs other packages: install it with npm');
  const { stdout } = await run(process.execPath, [join(dir, 'dist', 'cli.js'), 'version'], { timeout: 30_000, cwd: '/' });
  if (stdout.trim() !== version) throw new Error('the new version does not start');
}

/** Replaces a copy in npm's global directory. It has no dependencies, so npm itself is not needed. */
export async function updateGlobal(root = realpathSync(PACKAGE_ROOT), by: Get = get): Promise<string> {
  const release = await latestRelease(by);
  if (!newer(release.version, versionAt(root) ?? '0.0.0')) throw new Error('this is already the newest version');
  const tgz = await download(release, by);
  // Next to the old copy, so that a rename is enough. npm uses such names itself and ignores them.
  const id = randomBytes(4).toString('hex');
  const [staging, old] = [join(dirname(root), `.hostdog-new-${id}`), join(dirname(root), `.hostdog-old-${id}`)];
  try {
    unpack(tgz, staging);
    await tryOut(staging, release.version);
    renameSync(root, old);
    try {
      renameSync(staging, root);
    } catch (e) {
      renameSync(old, root);
      throw e;
    }
  } finally {
    rmSync(staging, { recursive: true, force: true });
    if (existsSync(root)) rmSync(old, { recursive: true, force: true });
  }
  return release.version;
}

/**
 * Runs as root. Updates the installed service. The new version installs itself, because only it knows what
 * it needs; it puts the old one back if the service does not stay up.
 */
export async function updateService(by: Get = get): Promise<string> {
  if (process.getuid?.() !== 0) throw new Error('this step needs root');
  const release = await latestRelease(by);
  if (!newer(release.version, versionAt(INSTALL_DIR) ?? '0.0.0')) throw new Error('this is already the newest version');
  const tgz = await download(release, by);
  const dir = `${INSTALL_DIR}.download`; // in /opt, where only root can write
  rmSync(dir, { recursive: true, force: true });
  try {
    unpack(tgz, dir);
    await tryOut(dir, release.version);
    await run(process.execPath, [join(dir, 'dist', 'cli.js'), '__apply', 'upgrade'], { timeout: 180_000, cwd: '/' }).catch((e: { stderr?: string; message: string }) => {
      throw new Error((e.stderr || e.message).trim().replace(/^hostdog: /, ''));
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  return release.version;
}
