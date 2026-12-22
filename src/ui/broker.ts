import { spawn, spawnSync } from 'node:child_process';
import { readFileSync, realpathSync } from 'node:fs';
import { defaultConfig, INSTALL_DIR, readConfig, SYSTEM_CONFIG } from '../config.ts';
import { restartService, USER, writePrivateFile } from '../install.ts';
import { updateGlobal, updateService } from '../update.ts';
import { errorText } from '../util.ts';
import { applyEdit, findAgents, revisionOf } from './edit.ts';
import { isPasswordHash, readPage } from './page.ts';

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

export interface UpdateResult {
  ok: boolean;
  error?: string;
}

/** Lets a page that is open stay signed in when the program behind it is replaced. */
export const RESUME = 'HOSTDOG_UI_SESSION';
const SESSION = /^[\w-]{43}$/;

export interface RunUiOptions {
  cli: string;
  configPath: string;
  port: number;
  service: boolean;
  proxyUrl: string | undefined;
  /** Session of the page that asked for the update which started this program. */
  resume?: string | undefined;
  /** Settings file of the page that stays open. Without it, the page is opened with a link and closes when idle. */
  page?: string | undefined;
}

/** Stores a new password for the page that stays open. */
export function savePassword(raw: unknown, file: string, gid?: number): SaveResult {
  try {
    const page = readPage(file);
    if (!page || !isPasswordHash(raw)) throw new Error('not a password');
    writePrivateFile(file, `${JSON.stringify({ ...page, password: raw, setup: null }, null, 2)}\n`, gid);
    return { ok: true };
  } catch (e) {
    return { ok: false, code: 'invalid', error: errorText(e) };
  }
}

/**
 * Runs the web server in a separate process. For the installed service that process has the rights of
 * the "hostdog" user only; this one keeps root and does nothing but save settings or a password and install updates.
 * It finds and checks an update by itself: the web server can only ask for one.
 */
export async function runUi(o: RunUiOptions): Promise<number> {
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
  if (o.resume && SESSION.test(o.resume)) env[RESUME] = o.resume;
  if (!o.service) Object.assign(env, { HOME: process.env['HOME'], HOSTDOG_STATE: process.env['HOSTDOG_STATE'], XDG_STATE_HOME: process.env['XDG_STATE_HOME'] });
  const child = spawn(process.execPath, [realpathSync(o.cli), '__ui-server', '--config', options.path, '--port', String(o.port), ...(o.service ? ['--service'] : []), ...(o.proxyUrl ? ['--proxy-url', o.proxyUrl] : []), ...(o.page ? ['--page', o.page] : [])], {
    stdio: ['ignore', 'inherit', 'inherit', 'ipc'],
    cwd: '/',
    env,
    ...account, // Node also clears supplementary groups when it changes the user
  });
  let updating = false;
  let relaunch: { session: string; port: number } | undefined;
  child.on('message', (m) => {
    const { id, edit, password, update } = (m ?? {}) as { id?: unknown; edit?: unknown; password?: unknown; update?: { session?: unknown; port?: unknown } };
    if (typeof id !== 'number') return;
    if (password && o.page) return void child.send({ id, result: savePassword(password, o.page, options.gid) });
    if (!update) return void child.send({ id, result: save(edit, options) });
    if (updating) return void child.send({ id, result: { ok: false, error: 'an update is already running' } });
    updating = true;
    (o.service ? updateService() : updateGlobal()).then(
      (version) => {
        console.log(`\nhostdog ${version}`);
        // systemd starts the page that stays open again, and its sessions are stored.
        if (!o.page) relaunch = { session: String(update.session), port: Number(update.port) };
        if (child.connected) child.send({ id, result: { ok: true } });
        setTimeout(() => child.kill('SIGTERM'), 500); // after the page has its answer
      },
      (e: unknown) => {
        updating = false;
        if (child.connected) child.send({ id, result: { ok: false, error: errorText(e) } });
        else console.error(`hostdog: ${errorText(e)}`);
      },
    );
  });
  let current = child;
  let stopped = false;
  const stop = (): void => {
    stopped = true;
    relaunch = undefined;
    current.kill('SIGTERM');
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
  return new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('exit', (code) => {
      if (!relaunch) return resolve(code ?? (stopped ? 0 : 1));
      // Everything from here on is the new version, this process included.
      const cli = o.service ? `${INSTALL_DIR}/dist/cli.js` : realpathSync(o.cli);
      const args = [cli, 'ui', '--port', String(relaunch.port), ...(o.service ? [] : ['--config', o.configPath]), ...(o.proxyUrl ? ['--proxy-url', o.proxyUrl] : [])];
      current = spawn(process.execPath, args, { stdio: 'inherit', cwd: '/', env: { ...process.env, [RESUME]: relaunch.session } });
      current.on('error', reject);
      current.on('exit', (c) => resolve(c ?? 1));
    });
  });
}
