#!/usr/bin/env node
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { accessSync, constants, existsSync, realpathSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { configPath, defaultConfig, INSTALL_DIR, PACKAGE_ROOT, parseConfig, readConfig, statePath, SYSTEM_CONFIG, SYSTEM_STATE, type Config } from './config.ts';
import { latestRelease, newer, placeOf, updateGlobal, versionAt } from './update.ts';
import { cleanText, errorText, log } from './util.ts';

const HELP = `hostdog - host intrusion watchdog for Linux servers

Usage: hostdog <command> [options]

Try it (no root, changes nothing):
  scan              Check this machine once and print the findings
  inspect           Let the Agent look for traces of an intrusion now (it also does so once a day)
  run               Watch in the foreground and print alerts

Install as a service:
  setup             Choose an Agent and alert channels, then install (asks for sudo)
  upgrade           Update to the newest version, including the installed service
  uninstall         Remove the service (--purge also removes settings and history)

Operate:
  status            Show whether detection is running and what it covers
  alerts            List recent alerts (-n 20)
  ui                Open the settings page in a browser (this machine only, --port 8377)
                    --code-server: open it through code-server's port forwarding
  ui enable         Keep the page open all the time, with a password (takes the same options)
  ui password       Print a link for choosing a new password
  ui disable        Close the page again
  login             Sign in to Claude Code with a Claude subscription (--console: API billing)
  doctor            Look for configuration and permission problems
  test              Send a test alert to every channel and try the Agent

Options:
  --config <file>   Use this configuration file (setup: install it without asking)
  --json            Machine-readable output (scan, inspect, alerts, status)
  --dry-run         setup: show what would be installed and stop
  -y, --yes         Do not ask for confirmation
  -h, --help        Show this help
`;

const version = (): string => versionAt(PACKAGE_ROOT) ?? 'unknown';
const say = (s: string): void => console.log(s);
const isRoot = (): boolean => process.getuid?.() === 0;

/** Re-runs a command through sudo. `user` limits it to the service account where root is not needed. */
function sudo(args: string[], o: { user?: string; input?: string; installed?: boolean } = {}): number {
  // Once installed, prefer the root-owned copy over the npm one, which a normal user may be able to change.
  const cli = o.installed ? `${INSTALL_DIR}/dist/cli.js` : realpathSync(fileURLToPath(import.meta.url));
  const own = `${INSTALL_DIR}/bin/node`;
  const node = o.installed && existsSync(own) ? own : process.execPath;
  const r = spawnSync('sudo', [...(o.user ? ['-u', o.user] : []), '--', node, cli, ...args], {
    stdio: [o.input === undefined ? 'inherit' : 'pipe', 'inherit', 'inherit'],
    ...(o.input === undefined ? {} : { input: o.input }),
  });
  if (r.error) throw new Error(`sudo: ${r.error.message}`);
  return r.status ?? 1;
}

const canRead = (p: string): boolean => {
  try {
    accessSync(p, constants.R_OK);
    return true;
  } catch {
    return false;
  }
};

/** The service's settings and database are private to its account, so switch to it when needed. */
function asService(argv: string[], explicitConfig: string | undefined): number | undefined {
  if (explicitConfig || process.env['HOSTDOG_CONFIG'] || process.env['HOSTDOG_STATE']) return undefined;
  if (!existsSync(join(INSTALL_DIR, 'dist', 'cli.js')) || process.env['HOSTDOG_AS_SERVICE']) return undefined;
  if (!isRoot() && canRead(SYSTEM_CONFIG) && canRead(SYSTEM_STATE)) return undefined;
  return sudo([...argv], { user: 'hostdog', installed: true });
}

function loadConfig(path: string): Config {
  const cfg = readConfig(path);
  if (!cfg) throw new Error(`no configuration at ${path}: run "hostdog setup"`);
  return cfg;
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

/** Resolves once the file holds other, valid settings. Mistakes are logged and the current settings stay in use. */
function settingsChanged(path: string, signal: AbortSignal): Promise<Config> {
  const version = (): string => {
    const st = statSync(path, { throwIfNoEntry: false });
    return st ? `${st.ino}/${st.mtimeMs}/${st.size}` : '';
  };
  let last = version();
  return new Promise((resolve) => {
    const timer = setInterval(() => {
      const now = version();
      if (now === last) return;
      last = now;
      try {
        const next = readConfig(path);
        if (!next) return;
        clearInterval(timer);
        resolve(next);
      } catch (e) {
        log('warn', `settings not applied: ${errorText(e)}`);
      }
    }, 1000);
    signal.addEventListener('abort', () => clearInterval(timer));
  });
}

/** Resolves once a click on "update" in the page has replaced this program. */
function programReplaced(signal: AbortSignal): Promise<'updated'> {
  const before = version();
  return new Promise((resolve) => {
    const timer = setInterval(() => {
      const now = versionAt(PACKAGE_ROOT); // missing for a moment while it is replaced
      if (now === undefined || now === before) return;
      clearInterval(timer);
      resolve('updated');
    }, 2000);
    signal.addEventListener('abort', () => clearInterval(timer));
  });
}

async function cmdRun(explicit: string | undefined): Promise<number> {
  const { Store } = await import('./store.ts');
  const { Daemon } = await import('./daemon.ts');
  const path = configPath(explicit);
  let cfg = readConfig(path);
  if (!cfg) {
    if (explicit) throw new Error(`no configuration at ${path}`);
    log('info', 'no configuration found: using defaults and printing alerts here');
    cfg = defaultConfig();
  }
  const dir = statePath();
  const store = new Store(dir);
  let successor: ChildProcess | undefined;
  const signal = new Promise<string>((resolve) => {
    for (const s of ['SIGINT', 'SIGTERM'] as const) process.on(s, () => (successor ? successor.kill(s) : resolve(s)));
  });
  const restartable = path !== SYSTEM_CONFIG && placeOf().mode === 'global';
  const newest = async (): Promise<string> => (await latestRelease()).version;
  for (;;) {
    const daemon = new Daemon(cfg, dir, store, { newest });
    daemon.start();
    log('info', `hostdog ${version()} is watching ${cfg.host}`);
    // The installed service is restarted when its settings are saved. In the foreground nobody does that.
    const watch = new AbortController();
    const why = await Promise.race([signal, ...(path === SYSTEM_CONFIG ? [] : [settingsChanged(path, watch.signal)]), ...(restartable ? [programReplaced(watch.signal)] : [])]);
    watch.abort();
    log('info', typeof why !== 'string' ? 'settings changed: applying them' : why === 'updated' ? `updated to ${version()}: restarting` : `${why}: stopping`);
    await daemon.stop();
    if (why === 'updated') {
      store.close();
      return new Promise((resolve, reject) => {
        successor = spawn(process.execPath, [...process.execArgv, ...process.argv.slice(1)], { stdio: 'inherit' });
        successor.on('error', reject);
        successor.on('exit', (code) => resolve(code ?? 1));
      });
    }
    if (typeof why === 'string') break;
    cfg = why;
  }
  store.close();
  return 0;
}

async function cmdScan(explicit: string | undefined, json: boolean): Promise<number> {
  const { scan } = await import('./scan.ts');
  const path = configPath(explicit);
  const cfg = canRead(path) ? loadConfig(path) : defaultConfig();
  return scan(cfg, json);
}

async function cmdInspect(explicit: string | undefined, json: boolean): Promise<number> {
  const { inspectNow } = await import('./inspect/command.ts');
  const cfg = loadConfig(configPath(explicit));
  if (cfg.agent.backend === 'none') throw new Error('the inspection needs an Agent: choose one in "hostdog ui" or "hostdog setup"');
  return inspectNow(cfg, statePath(), json);
}

async function cmdSetup(explicit: string | undefined, dryRun: boolean, yes: boolean): Promise<number> {
  const { wizard, maskConfig } = await import('./wizard.ts');
  const { unitFile, nodeSource } = await import('./install.ts');
  const { Prompter } = await import('./prompter.ts');
  if (!explicit && !process.stdin.isTTY && yes) throw new Error('--yes needs --config <file>');
  const p = new Prompter();
  try {
    if (!explicit && existsSync(SYSTEM_CONFIG) && !dryRun && !(await p.yes(`${SYSTEM_CONFIG} exists and will be replaced. Continue? / 已有配置将被覆盖，继续？`, false))) return 1;
    const cfg = explicit ? loadConfig(explicit) : await wizard(p);
    const node = nodeSource();
    const nodePath = node.copy ? `${INSTALL_DIR}/bin/node` : node.path;
    say(`\n${SYSTEM_CONFIG}:\n${JSON.stringify(maskConfig(cfg), null, 2)}\n`);
    say(cfg.lang === 'zh' ? '将以 root 执行：' : 'As root, this will:');
    say(`  - useradd --system hostdog`);
    say(`  - ${PACKAGE_ROOT} -> ${INSTALL_DIR}`);
    if (node.copy) say(`  - ${node.path} -> ${nodePath}`);
    say(`  - /etc/systemd/system/hostdog.service (enable, start)\n`);
    if (dryRun) {
      say(unitFile(nodePath));
      return 0;
    }
    if (!yes && !(await p.yes(cfg.lang === 'zh' ? '开始安装？' : 'Install now?', true))) return 1;
    p.close();
    const input = JSON.stringify(cfg);
    const code = isRoot() ? await apply('setup', input) : sudo(['__apply', 'setup'], { input });
    if (code !== 0) return code;
    const account = cfg.agent.backend === 'claude' && cfg.agent.auth === 'account';
    if (cfg.lang === 'zh') say(`\n✓ 已安装。接下来运行：${account ? 'hostdog login 登录 Claude，再运行 ' : ''}hostdog test`);
    else say(`\n✓ Installed. Next, run: ${account ? 'hostdog login to sign in to Claude, then ' : ''}hostdog test`);
    return code;
  } finally {
    p.close();
  }
}

async function cmdUpgrade(): Promise<number> {
  const here = version();
  const place = placeOf();
  const installed = versionAt(INSTALL_DIR);
  let latest: string | undefined;
  try {
    latest = (await latestRelease()).version;
  } catch (e) {
    // Without a connection, this copy can still be installed.
    if (!installed || !newer(here, installed)) throw e;
  }
  if (installed) {
    // Built from source, or just installed with npm: use this copy.
    if (place.mode === 'source' || (newer(here, installed) && !(latest && newer(latest, here)))) return isRoot() ? apply('upgrade') : sudo(['__apply', 'upgrade']);
    if (!latest || !newer(latest, installed)) {
      say(`hostdog ${installed} is the newest version`);
      return 0;
    }
    const code = isRoot() ? await apply('update') : sudo(['__apply', 'update']);
    if (code === 0) say(`✓ hostdog ${latest}`);
    return code;
  }
  if (!latest || !newer(latest, here)) {
    say(`hostdog ${here} is the newest version`);
    return 0;
  }
  if (!place.can) throw new Error(`hostdog ${latest} is available; to install it, run: ${place.command}`);
  say(`✓ hostdog ${await updateGlobal()}`);
  return 0;
}

/** The part of setup, upgrade, uninstall and "ui enable" that runs as root. */
async function apply(what: string | undefined, input?: string, page: { port?: number | undefined; proxyUrl?: string | undefined } = {}): Promise<number> {
  const { applySetup, applyUpgrade, applyUninstall } = await import('./install.ts');
  const step = (s: string): void => say(`  ${s}`);
  // Ctrl+C or a closed terminal must not leave a program that is only half replaced.
  if (what === 'upgrade' || what === 'update') for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) process.on(s, () => {});
  if (what === 'setup') applySetup(parseConfig(JSON.parse(input ?? (await readStdin()))), step);
  else if (what === 'upgrade') applyUpgrade(step);
  else if (what === 'update') await (await import('./update.ts')).updateService();
  else if (what === 'uninstall' || what === 'purge') applyUninstall(what === 'purge', step);
  else if (what === 'ui-enable') await (await import('./ui/permanent.ts')).enablePage(page, say);
  else if (what === 'ui-password') (await import('./ui/permanent.ts')).renewPassword(say);
  else if (what === 'ui-disable') (await import('./ui/permanent.ts')).disablePage(say);
  else throw new Error(`unknown step ${what}`);
  return 0;
}

async function cmdAlerts(limit: number, json: boolean): Promise<number> {
  const { Store } = await import('./store.ts');
  const { formatTime, safeLine } = await import('./format.ts');
  const file = join(statePath(), 'hostdog.db');
  if (!existsSync(file)) {
    say('No alerts: hostdog has not run on this machine yet.');
    return 0;
  }
  const store = new Store(statePath(), true);
  const list = store.recentAlerts(limit).reverse();
  store.close();
  if (json) say(JSON.stringify(list, null, 2));
  else if (list.length === 0) say('No alerts.');
  else
    for (const { alert, status, analysis } of list) {
      const lang = (process.env['LANG'] ?? '').startsWith('zh') ? 'zh' : 'en';
      say(`${alert.id}  ${formatTime(alert.ts)}  ${alert.severity.padEnd(8)}  ${status.padEnd(12)}  ${alert.title[lang]}`);
      const f = Object.entries(alert.event.fields).slice(0, 6).map(([k, v]) => `${k}=${safeLine(v, 120)}`);
      say(`          ${f.join('  ')}`);
      if (analysis) say(`          Agent: ${analysis.verdict} ${Math.round(analysis.confidence * 100)}% - ${safeLine(analysis.summary, 300)}`);
    }
  return 0;
}

/** Claude Code asks for the code itself, so it never passes through hostdog here. */
async function cmdLogin(explicit: string | undefined, method: 'claudeai' | 'console'): Promise<number> {
  const { loginCommand } = await import('./agents/account.ts');
  const { which } = await import('./wizard.ts');
  const cfg = loadConfig(configPath(explicit));
  const path = cfg.agent.backend === 'claude' ? cfg.agent.path : which('claude');
  if (!path) throw new Error('Claude Code was not found: sudo npm install -g @anthropic-ai/claude-code');
  const c = loginCommand(path, method, statePath());
  const code = spawnSync(c.command, c.args, { cwd: c.cwd, env: c.env, stdio: 'inherit' }).status ?? 1;
  if (code === 0 && !(cfg.agent.backend === 'claude' && cfg.agent.auth === 'account'))
    say('Signed in, but hostdog is not set to use this account yet: choose it under Agent in "hostdog ui", or set agent.auth to "account".');
  return code;
}

/** code-server announces its forwarding address to the terminals it opens. */
function codeServerAddress(): string {
  const uri = process.env['VSCODE_PROXY_URI'];
  if (!uri) throw new Error('--code-server works in a code-server terminal; elsewhere use --proxy-url https://<your code-server>/proxy/{{port}}/');
  return uri;
}

/** Turns the page that stays open on or off. It belongs to the installed service, so this always ends up as root. */
async function cmdPage(action: string, port: number | undefined, proxyUrl: string | undefined): Promise<number> {
  if (!['enable', 'password', 'disable'].includes(action)) throw new Error(`unknown: hostdog ui ${cleanText(action)}; use enable, password or disable`);
  const installed = versionAt(INSTALL_DIR);
  if (!installed) throw new Error('this needs the installed service: run "hostdog setup" first');
  if (newer(version(), installed)) throw new Error('the installed service is older than this version: run "hostdog upgrade" first');
  if (proxyUrl) (await import('./ui/proxy.ts')).publicAddress(proxyUrl, port ?? 8377);
  const options = [...(port === undefined ? [] : ['--port', String(port)]), ...(proxyUrl ? ['--proxy-url', proxyUrl] : [])];
  return isRoot() ? apply(`ui-${action}`, undefined, { port, proxyUrl }) : sudo(['__apply', `ui-${action}`, ...options], { installed: true });
}

async function cmdUi(explicit: string | undefined, wantedPort: number | undefined, proxyUrl: string | undefined): Promise<number> {
  const port = wantedPort ?? 8377;
  const { runUi, RESUME } = await import('./ui/broker.ts');
  const { PAGE_UNIT_PATH } = await import('./install.ts');
  const resume = process.env[RESUME];
  delete process.env[RESUME];
  // Checked here too, before anyone types a sudo password.
  if (proxyUrl) (await import('./ui/proxy.ts')).publicAddress(proxyUrl, port);
  const custom = explicit ?? process.env['HOSTDOG_CONFIG'];
  const cli = fileURLToPath(import.meta.url);
  if (custom) return runUi({ cli, configPath: resolve(custom), port, service: false, proxyUrl, resume });
  if (!existsSync(join(INSTALL_DIR, 'dist', 'cli.js'))) throw new Error('hostdog is not installed as a service yet: run "hostdog setup", or edit a file with --config <file>');
  if (!existsSync(join(INSTALL_DIR, 'web', 'index.html'))) throw new Error('the installed service is older than this version: run "hostdog upgrade" first');
  // Saving needs root, so continue in the root-owned copy.
  if (!isRoot()) return sudo(['ui', ...(wantedPort === undefined ? [] : ['--port', String(port)]), ...(proxyUrl ? ['--proxy-url', proxyUrl] : [])], { installed: true });
  // It is open already, at a fixed address. With --port, a second one is opened with a link.
  if (existsSync(PAGE_UNIT_PATH) && wantedPort === undefined && !resume) {
    (await import('./ui/permanent.ts')).showPage(say);
    return 0;
  }
  return runUi({ cli, configPath: SYSTEM_CONFIG, port, service: true, proxyUrl, resume });
}

/** What hostdog-ui.service runs. */
async function cmdPageService(): Promise<number> {
  const { runUi } = await import('./ui/broker.ts');
  const { PAGE_FILE, readPage } = await import('./ui/page.ts');
  const page = isRoot() ? readPage() : undefined;
  if (!page) throw new Error('internal command: use "hostdog ui enable"');
  return runUi({ cli: fileURLToPath(import.meta.url), configPath: SYSTEM_CONFIG, port: page.port, service: true, proxyUrl: page.proxyUrl ?? undefined, page: PAGE_FILE });
}

async function main(): Promise<number> {
  const argv = process.argv.slice(2);
  const { values: o, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      config: { type: 'string' },
      json: { type: 'boolean', default: false },
      'dry-run': { type: 'boolean', default: false },
      purge: { type: 'boolean', default: false },
      yes: { type: 'boolean', short: 'y', default: false },
      port: { type: 'string' },
      'code-server': { type: 'boolean', default: false },
      'proxy-url': { type: 'string' },
      service: { type: 'boolean', default: false },
      page: { type: 'string' },
      console: { type: 'boolean', default: false },
      number: { type: 'string', short: 'n', default: '20' },
      help: { type: 'boolean', short: 'h', default: false },
      version: { type: 'boolean', short: 'v', default: false },
    },
  });
  const port = o.port === undefined ? undefined : Number(o.port);
  if (port !== undefined && !(Number.isInteger(port) && port >= 0 && port <= 65535)) throw new Error('--port needs a number from 0 to 65535');
  const command = o.version ? 'version' : o.help ? 'help' : (positionals[0] ?? 'help');
  switch (command) {
    case 'help':
      say(HELP);
      return 0;
    case 'version':
      say(version());
      return 0;
    case 'scan':
      return cmdScan(o.config, o.json);
    case 'run':
      return cmdRun(o.config);
    case 'setup':
      return cmdSetup(o.config, o['dry-run'], o.yes);
    case 'upgrade':
      return cmdUpgrade();
    case 'uninstall': {
      const step = o.purge ? 'purge' : 'uninstall';
      if (!o.yes) {
        const { Prompter } = await import('./prompter.ts');
        const p = new Prompter();
        const go = await p.yes(o.purge ? 'Remove hostdog with its settings and alert history? / 删除 hostdog 及其配置和告警记录？' : 'Remove the hostdog service? / 删除 hostdog 服务？', false);
        p.close();
        if (!go) return 1;
      }
      return isRoot() ? apply(step) : sudo(['__apply', step]);
    }
    case 'ui': {
      const proxyUrl = o['proxy-url'] ?? (o['code-server'] ? codeServerAddress() : undefined);
      return positionals[1] ? cmdPage(positionals[1], port, proxyUrl) : cmdUi(o.config, port, proxyUrl);
    }
    case '__ui-service':
      return cmdPageService();
    case '__ui-server': {
      const { serveUi } = await import('./ui/server.ts');
      return serveUi({ configPath: o.config!, port: port!, service: o.service, proxyUrl: o['proxy-url'], page: o.page });
    }
    case '__apply':
      return apply(positionals[1], undefined, { port, proxyUrl: o['proxy-url'] });
    case 'alerts': {
      const n = Number(o.number);
      if (!Number.isInteger(n) || n < 1) throw new Error('-n needs a positive number');
      return asService(argv, o.config) ?? cmdAlerts(n, o.json);
    }
    case 'inspect':
      return asService(argv, o.config) ?? cmdInspect(o.config, o.json);
    case 'login':
      return asService(argv, o.config) ?? cmdLogin(o.config, o.console ? 'console' : 'claudeai');
    case 'status':
    case 'doctor':
    case 'test': {
      const code = asService(argv, o.config);
      if (code !== undefined) return code;
      const { status, doctor, test } = await import('./diagnose.ts');
      if (command === 'status') return status(o.json);
      if (command === 'doctor') return doctor(configPath(o.config));
      return test(loadConfig(configPath(o.config)));
    }
    default:
      process.stderr.write(`unknown command: ${cleanText(command)}\n\n${HELP}`);
      return 2;
  }
}

try {
  process.exitCode = await main();
} catch (e) {
  process.stderr.write(`hostdog: ${cleanText(errorText(e))}\n`);
  process.exitCode = 1;
}
