import { spawn, spawnSync } from 'node:child_process';
import { readFileSync, realpathSync } from 'node:fs';
import { defaultConfig, readConfig, SYSTEM_CONFIG } from '../config.ts';
import { restartService, USER, writePrivateFile } from '../install.ts';
import { errorText } from '../util.ts';
import { applyEdit, findAgents, revisionOf } from './edit.ts';

export interface SaveResult {
  ok: boolean;
  /** "conflict": the file changed meanwhile. "rolled-back": the service did not start with it. */
  code?: 'invalid' | 'conflict' | 'rolled-back';
  error?: string;
  restarted?: boolean;
}

export interface SaveOptions {
  path: string;
  /** Group that may read the file. Set only for the installed service. */
  gid?: number;
  /** Restarts the service and throws if it does not stay up. Absent when no service is installed. */
  restart?: () => void;
}

/** Validates, writes and activates an edit, putting the old file back if the service does not start. */
export function save(raw: unknown, o: SaveOptions): SaveResult {
  try {
    if ((raw as { revision?: unknown } | null)?.revision !== revisionOf(o.path)) return { ok: false, code: 'conflict' };
    const next = applyEdit(readConfig(o.path) ?? defaultConfig(), raw, findAgents(o.gid === undefined ? process.getuid!() : 0));
    const before = revisionOf(o.path) === 'none' ? undefined : readFileSync(o.path, 'utf8');
    writePrivateFile(o.path, `${JSON.stringify(next, null, 2)}\n`, o.gid);
    if (!o.restart) return { ok: true, restarted: false };
    try {
      o.restart();
      return { ok: true, restarted: true };
    } catch (e) {
      if (before === undefined) throw e;
      writePrivateFile(o.path, before, o.gid);
      let error = errorText(e);
      try {
        o.restart();
      } catch (again) {
        error += `; the previous settings did not start either: ${errorText(again)}`;
      }
      return { ok: false, code: 'rolled-back', error };
    }
  } catch (e) {
    return { ok: false, code: 'invalid', error: errorText(e) };
  }
}

/**
 * Runs the web server in a separate process. For the installed service that process has the rights of
 * the "hostdog" user only; this one keeps root and does nothing but save().
 */
export async function runUi(o: { cli: string; configPath: string; port: number; service: boolean; proxyUrl: string | undefined }): Promise<number> {
  const options: SaveOptions = { path: o.configPath };
  let account: { uid: number; gid: number } | undefined;
  if (o.service) {
    const id = (flag: string): number => Number(spawnSync('id', [flag, USER], { encoding: 'utf8' }).stdout.trim() || NaN);
    account = { uid: id('-u'), gid: id('-g') };
    if (!(account.uid > 0 && account.gid > 0)) throw new Error(`user ${USER} does not exist: run "hostdog setup"`);
    options.path = SYSTEM_CONFIG;
    options.gid = account.gid;
    options.restart = restartService;
  }
  const env: NodeJS.ProcessEnv = { PATH: process.env['PATH'], LANG: process.env['LANG'], SUDO_USER: process.env['SUDO_USER'], USER: process.env['USER'] };
  if (!o.service) Object.assign(env, { HOME: process.env['HOME'], HOSTDOG_STATE: process.env['HOSTDOG_STATE'], XDG_STATE_HOME: process.env['XDG_STATE_HOME'] });
  const child = spawn(process.execPath, [realpathSync(o.cli), '__ui-server', '--config', options.path, '--port', String(o.port), ...(o.service ? ['--service'] : []), ...(o.proxyUrl ? ['--proxy-url', o.proxyUrl] : [])], {
    stdio: ['ignore', 'inherit', 'inherit', 'ipc'],
    cwd: '/',
    env,
    ...account, // Node also clears supplementary groups when it changes the user
  });
  child.on('message', (m) => {
    const { id, edit } = (m ?? {}) as { id?: unknown; edit?: unknown };
    if (typeof id === 'number') child.send({ id, result: save(edit, options) });
  });
  const stop = (): void => void child.kill('SIGTERM');
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
  return new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('exit', (code) => resolve(code ?? 1));
  });
}
