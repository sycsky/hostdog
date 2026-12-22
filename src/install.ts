import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, chownSync, copyFileSync, cpSync, existsSync, lchownSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { untrustedReason } from './agents/trust.ts';
import { INSTALL_DIR, PACKAGE_ROOT, SYSTEM_CONFIG, SYSTEM_STATE, type Config } from './config.ts';
import { newer, versionAt } from './update.ts';
import { errorText } from './util.ts';

export const USER = 'hostdog';
export const UNIT_PATH = '/etc/systemd/system/hostdog.service';
const SHIPPED = ['dist', 'rules', 'web', 'package.json', 'LICENSE'];

export function unitFile(node: string): string {
  return `[Unit]
Description=hostdog host intrusion watchdog
Documentation=https://www.npmjs.com/package/hostdog
After=network-online.target systemd-journald.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=${USER}
Group=${USER}
SupplementaryGroups=systemd-journal
ExecStart=${node} ${INSTALL_DIR}/dist/cli.js run --config ${SYSTEM_CONFIG}
Restart=always
RestartSec=5
StateDirectory=hostdog
StateDirectoryMode=0700
UMask=0077

# Read-only access to every file and process, and nothing else that root can do.
AmbientCapabilities=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
NoNewPrivileges=yes
# CAP_SYS_PTRACE is only for reading /proc. These calls could change other processes, so they are blocked.
SystemCallFilter=~@debug @mount @module @reboot @swap @raw-io @obsolete @cpu-emulation process_vm_readv process_vm_writev
SystemCallErrorNumber=EPERM
SystemCallArchitectures=native

ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

# Monitoring must not starve the server.
Nice=5
MemoryHigh=768M
MemoryMax=1G
TasksMax=256

[Install]
WantedBy=multi-user.target
`;
}

/** Use the system's Node when only root can change it, so that it keeps getting updates. Otherwise keep a private copy. */
export function nodeSource(execPath = process.execPath): { path: string; copy: boolean } {
  const real = realpathSync(execPath);
  return untrustedReason(real, 0) === undefined && real.startsWith('/usr/') ? { path: real, copy: false } : { path: real, copy: true };
}

function ownByRoot(path: string): void {
  const st = lstatSync(path);
  if (st.isSymbolicLink()) throw new Error(`unexpected symbolic link in the package: ${path}`);
  if (process.getuid?.() === 0) lchownSync(path, 0, 0);
  chmodSync(path, st.isDirectory() || st.mode & 0o100 ? 0o755 : 0o644);
  if (st.isDirectory()) for (const name of readdirSync(path)) ownByRoot(join(path, name));
}

/**
 * Copies the program to a directory only root can write to. The npm directory is often writable by a
 * normal user, who could otherwise change what the service runs. Returns the Node path to use.
 * With `keepOld`, the previous copy stays next to it as "<directory>.old".
 */
export function installFiles(prefix = '', source = PACKAGE_ROOT, node = nodeSource(), keepOld = false): string {
  if (!existsSync(join(source, 'dist', 'cli.js'))) throw new Error('dist/cli.js is missing: run "npm run build" first');
  const target = prefix + INSTALL_DIR;
  const staging = `${target}.new`;
  const old = `${target}.old`;
  rmSync(staging, { recursive: true, force: true });
  mkdirSync(staging, { recursive: true, mode: 0o755 });
  for (const name of SHIPPED) if (existsSync(join(source, name))) cpSync(join(source, name), join(staging, name), { recursive: true });
  let nodePath = node.path;
  if (node.copy) {
    mkdirSync(join(staging, 'bin'));
    copyFileSync(node.path, join(staging, 'bin', 'node'));
    chmodSync(join(staging, 'bin', 'node'), 0o755);
    nodePath = `${INSTALL_DIR}/bin/node`;
  }
  ownByRoot(staging);
  // Make sure the copy works before it replaces the old one.
  execFileSync(node.copy ? join(staging, 'bin', 'node') : node.path, [join(staging, 'dist', 'cli.js'), 'version'], { stdio: 'pipe' });
  rmSync(old, { recursive: true, force: true });
  if (existsSync(target)) renameSync(target, old);
  renameSync(staging, target);
  if (!keepOld) rmSync(old, { recursive: true, force: true });
  return nodePath;
}

/** Installs this version, and puts the previous one back if `restart` throws. */
export function replaceFiles(restart: () => void, prefix = '', source = PACKAGE_ROOT, node = nodeSource()): void {
  const target = prefix + INSTALL_DIR;
  const unit = prefix + UNIT_PATH;
  const oldUnit = existsSync(unit) ? readFileSync(unit) : undefined;
  const nodePath = installFiles(prefix, source, node, true);
  writeFileSync(unit, unitFile(nodePath), { mode: 0o644 });
  try {
    restart();
  } catch (e) {
    if (!existsSync(`${target}.old`) || !oldUnit) throw e;
    rmSync(target, { recursive: true, force: true });
    renameSync(`${target}.old`, target);
    writeFileSync(unit, oldUnit, { mode: 0o644 });
    let outcome = 'the previous version is running again';
    try {
      restart();
    } catch (again) {
      outcome = `the previous version did not start either: ${errorText(again)}`;
    }
    throw new Error(`${errorText(e)}; ${outcome}`);
  }
  rmSync(`${target}.old`, { recursive: true, force: true });
}

/** An old copy of the command must not quietly take the service back to its own version. */
export function refuseOlder(prefix = '', source = PACKAGE_ROOT): void {
  const [ours, installed] = [versionAt(source), versionAt(prefix + INSTALL_DIR)];
  if (ours && installed && newer(installed, ours)) throw new Error(`the installed service is newer (${installed}) than this copy of hostdog (${ours}): run "npm install -g hostdog@latest" first`);
}

function must(command: string, args: string[]): string {
  const r = spawnSync(command, args, { encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`${command} ${args.join(' ')} failed: ${(r.stderr || r.error?.message || '').trim()}`);
  return r.stdout.trim();
}

function requireRoot(): void {
  if (process.getuid?.() !== 0) throw new Error('this step needs root');
}

/** Replaces a file in one step. With `gid`, it belongs to root and that group may read it. */
export function writePrivateFile(path: string, text: string, gid?: number): void {
  const dir = dirname(path);
  mkdirSync(dir, { recursive: true, mode: 0o750 });
  const tmp = `${path}.tmp`;
  rmSync(tmp, { force: true });
  // It holds webhook addresses and API keys, so it is never readable by everyone, not even briefly.
  writeFileSync(tmp, text, { mode: 0o640, flag: 'wx' });
  if (gid !== undefined) {
    chownSync(dir, 0, gid);
    chmodSync(dir, 0o750);
    chownSync(tmp, 0, gid);
  }
  renameSync(tmp, path);
}

export const writeConfigFile = (cfg: Config, path: string, gid?: number): void =>
  writePrivateFile(path, `${JSON.stringify(cfg, null, 2)}\n`, gid);

/** Runs as root. */
export function applySetup(cfg: Config, say: (s: string) => void): void {
  requireRoot();
  if (!existsSync('/run/systemd/system')) throw new Error('systemd is not running here; start "hostdog run" from your own supervisor instead');
  refuseOlder();
  if (spawnSync('id', ['-u', USER]).status !== 0) {
    say(`creating system user ${USER}`);
    must('useradd', ['--system', '--user-group', '--no-create-home', '--home-dir', SYSTEM_STATE, '--shell', '/usr/sbin/nologin', USER]);
  }
  const gid = Number(must('id', ['-g', USER]));
  say(`writing ${SYSTEM_CONFIG}`);
  writeConfigFile(cfg, SYSTEM_CONFIG, gid);
  say(`installing to ${INSTALL_DIR}`);
  writeFileSync(UNIT_PATH, unitFile(installFiles()), { mode: 0o644 });
  must('systemctl', ['daemon-reload']);
  must('systemctl', ['enable', 'hostdog.service']);
  say('starting hostdog.service');
  restartService();
}

/** Throws if the service does not stay up. */
export function restartService(): void {
  must('systemctl', ['restart', 'hostdog.service']);
  // Restart=always hides a crash loop, so look again after a moment.
  spawnSync('sleep', ['4']);
  if (spawnSync('systemctl', ['is-active', '--quiet', 'hostdog.service']).status !== 0)
    throw new Error('the service did not stay up; see: journalctl -u hostdog -n 50');
}

/** Runs as root. */
export function applyUpgrade(say: (s: string) => void): void {
  requireRoot();
  if (!existsSync(SYSTEM_CONFIG)) throw new Error('hostdog is not set up yet: run "hostdog setup"');
  refuseOlder();
  say(`installing to ${INSTALL_DIR} and restarting hostdog.service`);
  replaceFiles(() => {
    must('systemctl', ['daemon-reload']);
    restartService();
  });
}

/** Runs as root. */
export function applyUninstall(purge: boolean, say: (s: string) => void): void {
  requireRoot();
  spawnSync('systemctl', ['disable', '--now', 'hostdog.service'], { stdio: 'ignore' });
  rmSync(UNIT_PATH, { force: true });
  spawnSync('systemctl', ['daemon-reload'], { stdio: 'ignore' });
  rmSync(INSTALL_DIR, { recursive: true, force: true });
  say('service and program removed');
  if (purge) {
    rmSync(dirname(SYSTEM_CONFIG), { recursive: true, force: true });
    rmSync(SYSTEM_STATE, { recursive: true, force: true });
    spawnSync('userdel', [USER], { stdio: 'ignore' });
    say('configuration, history and user removed');
  } else say(`kept ${dirname(SYSTEM_CONFIG)} and ${SYSTEM_STATE}; use --purge to remove them`);
}
