import { execFile } from 'node:child_process';
import { lstatSync, readdirSync, readlinkSync, type Stats } from 'node:fs';
import { lstat, opendir } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { FileCollector, type FileState } from '../collectors/files.ts';
import { JournalCollector } from '../collectors/journal.ts';
import { ESTABLISHED, isLoopback, isPrivate, LISTEN, listPids, pidsByInode, readSockets } from '../collectors/proc.ts';
import { ProcessCollector } from '../collectors/process.ts';
import type { Store } from '../store.ts';
import type { Fields, HostEvent } from '../types.ts';
import { clip, readText } from '../util.ts';

/** Read-only looks at the machine for the daily inspection. Nothing here changes, sends or judges anything. */

export const SECTIONS = ['login', 'account', 'autostart', 'process', 'network', 'file', 'package', 'log', 'alert'] as const;
export type SectionName = (typeof SECTIONS)[number];

export interface Observation {
  section: SectionName;
  fields: Fields;
  /** What makes this the same thing tomorrow: no process ids, times or counts. */
  identity: string;
  /** Higher comes first. What does not fit is cut from the end, so a flood cannot push out the odd ones. */
  weight: number;
}

export interface Context {
  now: number;
  since: number;
  store: Store;
  /** Where the host's own files are: the service itself has a private /tmp. */
  root: string;
  /** What could not be looked at. */
  gaps: string[];
}

export const DAY = 24 * 3600_000;
const TEMP = /^\/(?:tmp|var\/tmp|dev\/shm|run\/shm|run\/user\/\d+)\//;
const HIDDEN = /\/\.[^/]/;
/** Where developer tools live in a home directory. */
const TOOLS = /^\/(?:root|home\/[^/]+)\/\.(?:local|nvm|npm|cargo|rustup|vscode-server|cursor-server|pyenv|rbenv|volta|bun|deno|cache)\//;
/** Lines of Ubuntu's own .bashrc. Compared in full, so nothing can hide by resembling them. */
const USUAL_LINES = new Set([
  '[ -x /usr/bin/lesspipe ] && eval "$(SHELL=/bin/sh lesspipe)"',
  'test -r ~/.dircolors && eval "$(dircolors -b ~/.dircolors)" || eval "$(dircolors -b)"',
]);
const SSHD = /^(?:PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords|AuthorizedKeys\w*|AuthorizedPrincipals\w*|TrustedUserCAKeys|ForceCommand|Match|AllowUsers|AllowGroups|Port|Subsystem|PermitUserEnvironment)\b/i;
/** Directories the desktop and X11 create in every /tmp. */
const TEMP_USUAL = /^\/tmp\/\.(?:X11|ICE|font|XIM|Test)-unix$/;
/** Lines worth showing from shell start-up files, which are otherwise private and long. */
const NOTABLE = /\b(?:curl|wget|base64|ncat?|socat|nohup|chattr|eval|LD_PRELOAD)\b|\/dev\/(?:tcp|shm)|\/tmp\/|\b(?:python[\d.]*|perl|php|ruby) -[cer]\b/;
/** Tools an intruder replaces to stay hidden, and the ways in. */
const CORE_PACKAGES = 'bash coreutils cron findutils iproute2 kmod libc6 libpam-modules libpam-runtime login lsof net-tools openssh-client openssh-server passwd procps psmisc rsyslog sudo systemd util-linux'.split(' ');

const stamp = (ms: number): string => new Date(ms).toISOString().slice(0, 16).replace('T', ' ');

function output(command: string, args: string[]): Promise<string | undefined> {
  return new Promise((resolve) => {
    execFile(command, args, { timeout: 60_000, maxBuffer: 16 * 1024 * 1024, env: { PATH: '/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL: 'C' } }, (e, stdout) =>
      // Both dpkg queries exit with 1 when they have something to say.
      resolve(e && typeof e.code !== 'number' ? undefined : stdout),
    );
  });
}

/** Which package each file came from. Undefined when this system has no dpkg. */
async function owners(paths: Iterable<string>): Promise<((path: string) => string | undefined) | undefined> {
  const list = [...new Set(paths)].filter((p) => p.startsWith('/') && !/[*?[\]\\]/.test(p)).slice(0, 3000);
  if (list.length === 0) return () => undefined;
  // Packages may still list /bin/x although /bin is a link to /usr/bin.
  const short = (p: string): string => p.replace(/^\/usr(?=\/(?:s?bin|lib)\/)/, '');
  const out = await output('dpkg-query', ['-S', ...new Set(list.flatMap((p) => [p, short(p)]))]);
  if (out === undefined) return undefined;
  const found = new Map<string, string>();
  for (const line of out.split('\n')) {
    const at = line.lastIndexOf(': /');
    if (at > 0 && !line.startsWith('diversion by')) found.set(line.slice(at + 2), line.slice(0, at).split(',')[0]!.replace(/:\w+$/, ''));
  }
  return (p) => found.get(p) ?? found.get(short(p));
}

/* ---- logins and commands ---- */

async function login(c: Context): Promise<Observation[]> {
  const groups = new Map<string, { type: string; fields: Fields; count: number; first: number; last: number }>();
  const failed = new Map<string, { count: number; users: Set<string>; last: number }>();
  const journal = new JournalCollector();
  await journal.once((ev) => {
    if (ev.type === 'ssh.failed') {
      const ip = String(ev.fields['ip']);
      const f = failed.get(ip) ?? { count: 0, users: new Set<string>(), last: 0 };
      f.count++;
      f.last = ev.ts;
      if (f.users.size < 6) f.users.add(clip(String(ev.fields['user']), 40));
      failed.set(ip, f);
      return;
    }
    const { tty: _tty, ...fields } = ev.fields;
    const key = JSON.stringify([ev.type, fields]);
    const g = groups.get(key) ?? { type: ev.type, fields, count: 0, first: ev.ts, last: ev.ts };
    g.count++;
    g.last = ev.ts;
    groups.set(key, g);
  });
  const status = journal.status();
  if (status.state !== 'ok') c.gaps.push(`logins and sudo: ${status.detail}`);

  const out: Observation[] = [...groups].map(([identity, g]) => ({
    section: 'login', identity,
    weight: g.type === 'sudo.command' ? 1 : g.type === 'ssh.accepted' ? (failed.has(String(g.fields['ip'])) ? 8 : 4) : 6,
    fields: { event: g.type, ...g.fields, ...(g.count > 1 ? { count: g.count, first: stamp(g.first) } : {}), last: stamp(g.last) },
  }));
  const top = [...failed].sort((a, b) => b[1].count - a[1].count);
  out.push(...top.slice(0, 15).map(([ip, f]): Observation => ({ section: 'login', identity: `failed/${ip}`, weight: 3, fields: { event: 'ssh.failed', ip, count: f.count, users: [...f.users].join(', '), last: stamp(f.last) } })));
  if (top.length > 15)
    out.push({ section: 'login', identity: 'failed/rest', weight: 2, fields: { event: 'ssh.failed', addresses: top.length - 15, count: top.slice(15).reduce((n, [, f]) => n + f.count, 0) } });
  return out;
}

/* ---- accounts, scheduled jobs, services, keys ---- */

interface User { name: string; uid: number; gid: number; home: string; shell: string }

export function users(): User[] {
  return (readText('/etc/passwd') ?? '').split('\n').flatMap((l) => {
    const p = l.split(':');
    return p.length < 7 ? [] : [{ name: p[0]!, uid: Number(p[2]), gid: Number(p[3]), home: p[5]!, shell: p[6]! }];
  });
}

function account(): Observation[] {
  const out: Observation[] = users()
    .filter((u) => u.uid === 0 || !/(?:nologin|false|sync)$/.test(u.shell))
    .map((u) => ({ section: 'account', identity: `user/${u.name}/${u.uid}/${u.shell}`, weight: u.uid === 0 && u.name !== 'root' ? 10 : u.uid < 1000 && u.uid > 0 ? 5 : 3, fields: { user: u.name, uid: u.uid, home: u.home, shell: u.shell } }));
  for (const line of (readText('/etc/group') ?? '').split('\n')) {
    const [name = '', , , members = ''] = line.split(':');
    if (members && /^(?:root|sudo|wheel|admin|adm|docker|lxd|libvirt|disk|shadow)$/.test(name))
      out.push({ section: 'account', identity: `group/${name}/${members}`, weight: 3, fields: { group: name, members } });
  }
  return out;
}

/** Everything that starts by itself, and the keys that open the door. */
async function autostart(c: Context): Promise<Observation[]> {
  const files: HostEvent[] = [];
  const homes = ['/root', '/home/*'].flatMap((h) => ['.config/systemd/user/*.service', '.config/systemd/user/*.timer', '.config/autostart/*', '.bashrc', '.bash_profile', '.bash_login', '.profile', '.zshrc', '.zprofile', '.ssh/rc', '.ssh/environment'].map((f) => `${h}/${f}`));
  const collector = new FileCollector(1, homes, { ready: () => false, finish: () => {}, all: (): FileState[] => [], put: () => {}, remove: () => {} });
  await collector.once((ev) => files.push(ev));
  const status = collector.status();
  if (status.state !== 'ok') c.gaps.push(`critical files: ${status.detail}`);

  const packageOf = await owners(files.map((f) => String(f.fields['path'])));
  const out: Observation[] = [];
  for (const { fields } of files) {
    const path = String(fields['path']);
    const lines = String(fields['added'] ?? '').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
    const owner = packageOf?.(path);
    const st = lstatSync(path, { throwIfNoEntry: false });
    const add = (what: Fields, identity: string, weight: number): void => {
      out.push({
        section: 'autostart', identity: `${path}/${identity}`, weight: weight + (owner ? 0 : 1) + (st && st.ctimeMs > c.since ? 3 : 0),
        fields: { path, ...what, ...(packageOf ? { package: owner ?? 'none' } : {}), ...(st ? { changed: stamp(st.ctimeMs) } : {}) },
      });
    };
    if (/\/authorized_keys2?$/.test(path)) for (const key of lines) add({ key }, key, 4);
    else if (path === '/etc/ld.so.preload') lines.forEach((line) => add({ line }, line, 10));
    else if (/^\/etc\/(?:crontab|cron\.d\/|rc\.local)|\/crontabs\//.test(path)) lines.filter((l) => !/^[A-Z_]+\s*=/.test(l)).forEach((line) => add({ line }, line, 3));
    else if (/^\/etc\/cron\./.test(path)) {
      if (!owner) add({ line: lines.slice(0, 6).join(' ⏎ ') }, lines.join('\n'), 4);
    } else if (/^\/etc\/ssh\//.test(path)) {
      const set = lines.filter((l) => SSHD.test(l)).join(' ⏎ ');
      if (set) add({ line: set }, set, 3);
    } else if (/\.(?:service|timer|socket|path|conf|desktop)$/.test(path)) {
      const run = lines.filter((l) => /^(?:Exec\w*|User|OnCalendar|OnBootSec|OnUnit\w+|ListenStream|PathChanged|Environment)=/.test(l) && (NOTABLE.test(l) || !l.startsWith('Environment='))).join(' ⏎ ');
      if (run) add({ line: run }, run, 3);
    } else if (/^\/etc\/sudoers/.test(path)) lines.filter((l) => !l.startsWith('Defaults') && !l.startsWith('@')).forEach((line) => add({ line }, line, /NOPASSWD/.test(line) ? 4 : 2));
    else if (/profile|bashrc|bash_|zshrc|zprofile|environment|\.ssh\/rc/.test(path)) lines.filter((l) => NOTABLE.test(l) && !USUAL_LINES.has(l)).slice(0, 5).forEach((line) => add({ line }, line, owner ? 1 : 3));
  }
  return out;
}

/* ---- running programs and connections ---- */

interface Running { user: string; program: string; exe: string; cmdline: string }

/** Our own process and what it started: known by process id, so nobody else can claim to be us. */
function ownTree(parents: Map<number, number>): Set<number> {
  const own = new Set([process.pid]);
  for (let grew = true; grew; ) {
    grew = false;
    for (const [pid, ppid] of parents) {
      if (own.has(ppid) && !own.has(pid)) {
        own.add(pid);
        grew = true;
      }
    }
  }
  return own;
}

async function running(c: Context): Promise<Observation[]> {
  const events: HostEvent[] = [];
  const collector = new ProcessCollector(1);
  await collector.once((ev) => events.push(ev));
  const status = collector.status();
  if (status.state !== 'ok') c.gaps.push(`processes: ${status.detail}`);

  const names = new Map(users().map((u) => [u.uid, u.name]));
  const own = ownTree(new Map(events.map((e) => [Number(e.fields['pid']), Number(e.fields['ppid'])])));
  const boot = Number(/^btime (\d+)/m.exec(readText('/proc/stat') ?? '')?.[1] ?? 0) * 1000;
  const shells = new Map(events.filter((e) => e.type === 'process.shell_socket').map((e) => [Number(e.fields['pid']), String(e.fields['remote'])]));
  const starts = events.filter((e) => e.type === 'process.start' && !own.has(Number(e.fields['pid'])));
  const real = (exe: string): string => exe.replace(/ \(deleted\)$/, '');
  const packageOf = await owners(starts.map((e) => real(String(e.fields['exe'] ?? ''))));

  const table = new Map<number, Running>();
  const groups = new Map<string, Observation & { pids: number[]; started: number }>();
  for (const { fields: f } of starts) {
    const pid = Number(f['pid']);
    const exe = String(f['exe'] ?? '');
    const cmdline = String(f['cmdline'] ?? '');
    const user = names.get(Number(f['uid'])) ?? String(f['uid'] ?? '?');
    table.set(pid, { user, program: String(f['comm']), exe, cmdline });
    // Numbers differ from run to run; the rest tells one job from another.
    const identity = [user, real(exe) || f['comm'], cmdline.replace(/\d+/g, '#').slice(0, 300)].join('\u0000');
    const old = groups.get(identity);
    if (old) {
      old.pids.push(pid);
      continue;
    }
    const owner = exe ? packageOf?.(real(exe)) : undefined;
    const remote = shells.get(pid);
    // A program that runs from memory or was replaced on disk; package updates cause the second.
    const gone = exe.endsWith(' (deleted)') || exe.startsWith('/memfd:');
    const odd = TEMP.test(exe) || HIDDEN.test(exe.replace(TOOLS, '/'));
    const masked = /^\[.*\]$/.test(cmdline.trim()) && exe !== '';
    const ticks = Number(readText(`/proc/${pid}/stat`)?.split(') ').at(-1)?.split(' ')[19]);
    const cwd = String(f['cwd'] ?? '');
    groups.set(identity, {
      section: 'process', identity, pids: [pid], started: boot + ticks * 10,
      weight: (remote ? 10 : 0) + (masked ? 8 : 0) + (gone ? 5 : 0) + (odd ? 5 : 0) + (exe && packageOf && !owner ? 2 : 0) + (f['euid'] === 0 && !owner ? 1 : 0) + (NOTABLE.test(cmdline) ? 2 : 0) + (TEMP.test(`${cwd}/`) ? 1 : 0),
      fields: {
        user, ...(f['euid'] !== f['uid'] ? { runsAs: names.get(Number(f['euid'])) ?? String(f['euid']) } : {}),
        name: String(f['comm']), exe: exe || '(not readable)', cmdline: clip(cmdline, 300),
        ...(exe && packageOf ? { package: owner ?? 'none' } : {}), ...(cwd && cwd !== '/' ? { cwd } : {}),
        parent: String(f['parentComm'] ?? f['ppid']), ...(remote ? { shellConnectedTo: remote } : {}),
      },
    });
  }
  const out: Observation[] = [...groups.values()].map(({ pids, started, ...x }) => ({
    ...x, fields: { ...x.fields, pid: pids[0]!, ...(pids.length > 1 ? { count: pids.length } : {}), ...(boot && started ? { started: stamp(started) } : {}) },
  }));

  const sockets = readSockets();
  const open = new Set(sockets.filter((s) => s.state === LISTEN).map((s) => s.localPort));
  const wanted = sockets.filter((s) => s.state === LISTEN || (s.state === ESTABLISHED && !open.has(s.localPort) && !isLoopback(s.remoteIp)));
  const holder = pidsByInode(new Set(wanted.map((s) => s.inode)));
  const links = new Map<string, Observation & { count: number }>();
  let unknown = 0;
  for (const s of wanted) {
    const pid = holder.get(s.inode);
    if (pid !== undefined && own.has(pid)) continue;
    const p = pid === undefined ? undefined : table.get(pid);
    if (!p) unknown++;
    const listening = s.state === LISTEN;
    const where: Fields = listening ? { listens: `${s.localIp}:${s.localPort}` } : { connectsTo: `${s.remoteIp}:${s.remotePort}` };
    const who: Fields = { user: names.get(s.uid) ?? String(s.uid), program: p?.program ?? '(unknown)', ...(p?.exe ? { exe: p.exe } : {}) };
    const identity = JSON.stringify([where, who]);
    const old = links.get(identity);
    if (old) old.count++;
    else
      links.set(identity, {
        section: 'network', identity, count: 1, fields: { ...where, ...who, ...(pid === undefined ? {} : { pid }) },
        weight: (listening ? (isLoopback(s.localIp) ? 1 : 4) : isPrivate(s.remoteIp) ? 2 : 3) + (p && (TEMP.test(p.exe) || HIDDEN.test(p.exe) || p.exe.endsWith('(deleted)')) ? 5 : 0),
      });
  }
  if (unknown > 0) c.gaps.push(`network: the program behind ${unknown} connections or ports is unknown`);
  out.push(...[...links.values()].map(({ count, ...x }) => ({ ...x, fields: { ...x.fields, ...(count > 1 ? { count } : {}) } })));
  return out;
}

/* ---- files ---- */

interface Found { path: string; st: Stats }

/** Walks without following links or leaving the file system, within a budget shared by all directories. */
async function walk(root: string, dir: string, depth: number, budget: { entries: number; until: number }, keep: (f: Found) => boolean): Promise<Found[]> {
  const out: Found[] = [];
  const start = await lstat(root + dir).catch(() => undefined);
  if (!start?.isDirectory()) return out;
  const todo = [{ dir, depth }];
  for (let next = todo.shift(); next; next = todo.shift()) {
    let handle;
    try {
      handle = await opendir(root + next.dir);
    } catch {
      continue;
    }
    for await (const e of handle) {
      if (budget.entries-- <= 0 || Date.now() > budget.until) return out;
      const path = join(next.dir, e.name);
      const st = await lstat(root + path).catch(() => undefined);
      if (!st) continue;
      if (st.isDirectory()) {
        if (next.depth > 1 && st.dev === start.dev) todo.push({ dir: path, depth: next.depth - 1 });
      } else if (st.isFile() && keep({ path, st })) out.push({ path, st });
    }
  }
  return out;
}

/** Many changes in one directory become a single entry. */
function byDirectory(list: Found[], of: (path: string) => string, single: (f: Found) => Observation, group: (dir: string, files: Found[]) => Observation): Observation[] {
  const dirs = new Map<string, Found[]>();
  for (const f of list) dirs.set(of(f.path), [...(dirs.get(of(f.path)) ?? []), f]);
  return [...dirs].flatMap(([dir, files]) => (files.length <= 6 ? files.map(single) : [group(dir, files)]));
}

/** Package work of the last day, from dpkg's own log. */
export function packageLog(text: string, since: number): Array<{ ts: number; action: string; name: string; from: string; to: string }> {
  return text.split('\n').flatMap((l) => {
    const m = /^(\S+ \S+) (install|upgrade|remove|purge) ([^\s:]+)\S* (\S+) (\S+)$/.exec(l);
    const ts = m ? Date.parse(m[1]!.replace(' ', 'T')) : NaN; // local time
    return m && ts > since ? [{ ts, action: m[2]!, name: m[3]!, from: m[4]!, to: m[5]! }] : [];
  });
}

async function files(c: Context): Promise<Observation[]> {
  const out: Observation[] = [];
  const names = new Map(users().map((u) => [u.uid, u.name]));
  const owner = (st: Stats): string => names.get(st.uid) ?? String(st.uid);
  const budget = { entries: 80_000, until: Date.now() + 20_000 };
  const recent = ({ st }: Found): boolean => st.ctimeMs > c.since;
  const special = ({ st }: Found): boolean => (st.mode & 0o4000) !== 0 && (st.mode & 0o111) !== 0;

  const work = packageLog(`${readText('/var/log/dpkg.log.1') ?? ''}\n${readText('/var/log/dpkg.log') ?? ''}`, c.since);
  // One apt command touches many packages: they belong together.
  const batches: Array<{ action: string; start: number; end: number; names: string[] }> = [];
  for (const w of work) {
    const b = batches.findLast((x) => x.action === w.action && w.ts - x.end < 5 * 60_000);
    if (b) [b.end, b.names] = [w.ts, [...b.names, w.name]];
    else batches.push({ action: w.action, start: w.ts, end: w.ts, names: [w.name] });
  }
  out.push(...batches.map((b): Observation => ({ section: 'package', identity: `${b.action}/${b.names.join()}`, weight: 3, fields: { action: b.action, packages: b.names.join(', '), ...(b.names.length > 1 ? { count: b.names.length } : {}), time: stamp(b.start) } })));
  const touched = new Set(work.map((w) => w.name));

  // Changed programs and settings. The change time is used because the modification time is easily faked.
  const system: Found[] = [];
  for (const [dir, depth] of [['/etc', 4], ['/usr/bin', 1], ['/usr/sbin', 1], ['/usr/local', 4], ['/usr/lib/systemd/system', 2], ['/usr/lib/x86_64-linux-gnu/security', 1], ['/boot', 1], ['/opt', 2], ['/root', 1]] as const)
    system.push(...(await walk(c.root, dir, depth, budget, (f) => recent(f) || special(f))));
  const packageOf = await owners(system.map((f) => f.path));
  const expected = (f: Found): boolean => {
    const p = packageOf?.(f.path);
    return p !== undefined && (touched.has(p) || !recent(f));
  };
  const updated = system.filter((f) => expected(f) && recent(f)).length;
  if (updated) out.push({ section: 'file', identity: 'updated', weight: 0, fields: { note: 'files changed by the package updates listed under "package"', count: updated } });
  const describe = ({ path, st }: Found): Fields => ({
    path, owner: owner(st), mode: (st.mode & 0o7777).toString(8), size: st.size, changed: stamp(st.ctimeMs), ...(Math.abs(st.ctimeMs - st.mtimeMs) > DAY ? { modificationTime: stamp(st.mtimeMs) } : {}),
  });
  out.push(...byDirectory(system.filter((f) => !expected(f)), dirname,
    (f) => ({ section: 'file', identity: f.path, weight: (special(f) ? 8 : 0) + (/^\/usr\/s?bin\//.test(f.path) ? 6 : 3), fields: { ...describe(f), ...(special(f) ? { setuid: true } : {}), ...(packageOf ? { package: packageOf(f.path) ?? 'none' } : {}) } }),
    (dir, list) => ({ section: 'file', identity: `${dir}/*`, weight: list.some(special) ? 8 : 4, fields: { path: `${dir}/*`, count: list.length, examples: list.slice(0, 8).map((f) => basename(f.path)).join(', '), changed: stamp(Math.max(...list.map((f) => f.st.ctimeMs))) } })));

  // Pages of a web server: a new script there may be a web shell.
  const web: Found[] = [];
  for (const dir of ['/var/www', '/srv', '/usr/share/nginx/html']) web.push(...(await walk(c.root, dir, 7, budget, (f) => recent(f) && /\.(?:php\d?|phtml|jspx?|aspx?|ashx|cgi|pl|py|sh)$/i.test(f.path))));
  out.push(...byDirectory(web, dirname, (f) => ({ section: 'file', identity: f.path, weight: 5, fields: describe(f) }),
    (dir, list) => ({ section: 'file', identity: `${dir}/*`, weight: 4, fields: { path: `${dir}/*`, count: list.length, examples: list.slice(0, 8).map((f) => basename(f.path)).join(', '), changed: stamp(Math.max(...list.map((f) => f.st.ctimeMs))) } })));

  // Programs in places anyone can write to, however old.
  const temp: Found[] = [];
  for (const dir of ['/dev/shm', '/var/tmp', '/tmp']) temp.push(...(await walk(c.root, dir, 4, budget, ({ path, st }) => (st.mode & 0o111) !== 0 || (HIDDEN.test(path) && dirname(path) === dir))));
  const top = (p: string): string => /^\/(?:dev\/shm|var\/tmp|tmp)\/[^/]+/.exec(p)![0];
  out.push(...byDirectory(temp.filter((f) => !TEMP_USUAL.test(top(f.path))), top,
    (f) => ({ section: 'file', identity: f.path, weight: (special(f) ? 9 : 0) + (HIDDEN.test(f.path) ? 5 : 3) + (f.st.uid < 1000 ? 1 : 0), fields: { ...describe(f), ...(special(f) ? { setuid: true } : {}) } }),
    (dir, list) => ({ section: 'file', identity: `${dir}/**`, weight: (list.some(special) ? 9 : 0) + (HIDDEN.test(dir) ? 4 : 1), fields: { path: `${dir}/**`, programs: list.length, owner: owner(list[0]!.st), examples: list.slice(0, 5).map((f) => basename(f.path)).join(', '), changed: stamp(Math.max(...list.map((f) => f.st.ctimeMs))) } })));
  if (budget.entries <= 0 || Date.now() > budget.until) c.gaps.push('files: too many to look at all of them');
  return out;
}

/** Compares the tools that would reveal an intruder with the checksums their packages came with. */
async function packages(c: Context): Promise<Observation[]> {
  const out: Observation[] = [];
  const text = await output('dpkg', ['--verify', ...CORE_PACKAGES]);
  if (text === undefined) c.gaps.push('packages: system programs were not verified (dpkg is not available)');
  let unreadable = 0;
  for (const line of (text ?? '').split('\n')) {
    const m = /^(missing|[?.\w]{9})\s+(c )?\s*(\/.*?)(?: \((.*)\))?$/.exec(line);
    if (!m) continue;
    const [, what = '', conf, path = '', why = ''] = m;
    if (/denied/i.test(why) || (what !== 'missing' && what[2] !== '5')) unreadable++;
    else out.push({ section: 'package', identity: `verify/${path}`, weight: conf ? 2 : 10, fields: { check: what === 'missing' ? 'file is missing' : 'content differs from the package', path, kind: conf ? 'settings file' : 'program or library' } });
  }
  if (unreadable) c.gaps.push(`packages: ${unreadable} files could not be verified`);
  // Letters after the last bracket: O = built outside the kernel, E = unsigned.
  for (const line of (readText('/proc/modules') ?? '').split('\n')) {
    const flags = /\(([A-Z]+)\)\s*$/.exec(line)?.[1];
    if (flags) out.push({ section: 'package', identity: `module/${line.split(' ')[0]}`, weight: 5, fields: { kernelModule: line.split(' ')[0]!, flags } });
  }
  return out;
}

/* ---- logs and histories ---- */

function logs(c: Context): Observation[] {
  const out: Observation[] = [];
  for (const path of ['auth.log', 'secure', 'syslog', 'messages', 'kern.log', 'audit/audit.log', 'wtmp', 'btmp', 'lastlog'].map((f) => `/var/log/${f}`)) {
    const st = lstatSync(path, { throwIfNoEntry: false });
    if (!st) continue;
    const rotated = lstatSync(`${path}.1`, { throwIfNoEntry: false });
    const target = st.isSymbolicLink() ? readlinkSync(path) : undefined;
    out.push({ section: 'log', identity: `${path}/${target ?? (st.size === 0 ? 'empty' : '')}`, weight: target ? 9 : st.size === 0 && !rotated ? 5 : 1, fields: { path, ...(target ? { linksTo: target } : { size: st.size }), written: stamp(st.mtimeMs), ...(rotated ? { rotated: stamp(rotated.mtimeMs) } : {}) } });
  }
  for (const u of users().filter((x) => (x.uid === 0 || x.uid >= 1000) && x.home.length > 1 && !/nologin|false/.test(x.shell))) {
    // Only whether it is there: what people typed stays private.
    for (const f of ['.bash_history', '.zsh_history']) {
      try {
        const path = join(u.home, f);
        const st = lstatSync(path);
        const state = st.isSymbolicLink() ? `links to ${readlinkSync(path)}` : st.size === 0 ? 'empty' : '';
        if (state) out.push({ section: 'log', identity: `${path}/${state}`, weight: st.isSymbolicLink() ? 7 : 3, fields: { path, state, changed: stamp(st.ctimeMs) } });
      } catch {
        // absent, or not ours to see
      }
    }
  }
  if (c.root === '' && /\/systemd-private-\S+ \/tmp /.test(readText('/proc/self/mountinfo') ?? '')) c.gaps.push("files: the host's /tmp is out of reach");
  return out;
}

/* ---- what the detection already noticed ---- */

export const INSPECTION_RULE = 'daily-inspection';

function known(c: Context): Observation[] {
  const out: Observation[] = [];
  const groups = new Map<string, Observation & { count: number }>();
  const add = (identity: string, weight: number, fields: Fields): void => {
    const old = groups.get(identity);
    if (old) old.count++;
    else groups.set(identity, { section: 'alert', identity, weight, fields, count: 1 });
  };
  const gist = (f: Fields): string => clip(Object.entries(f).filter(([k]) => !['mode', 'gid'].includes(k)).map(([k, v]) => `${k}=${clip(String(v), 200)}`).join(' '), 400);
  for (const { alert: a, status, analysis } of c.store.alertsSince(c.since)) {
    if (a.ruleId === INSPECTION_RULE) continue; // its own words are not evidence
    add(`${a.ruleId}/${Object.values(a.event.fields).filter((v) => typeof v === 'string').join('/').replace(/\d+/g, '#').slice(0, 200)}`, { info: 1, low: 2, medium: 4, high: 6, critical: 8 }[a.severity],
      { alert: a.ruleId, title: a.title.en, severity: a.severity, status, time: stamp(a.ts), details: gist(a.event.fields), ...(analysis ? { triage: analysis.verdict } : {}) });
  }
  for (const e of c.store.eventsSince(c.since).filter((x) => /^(?:file\.|net\.listen|self\.)/.test(x.type)))
    add(`${e.type}/${e.fields['path'] ?? e.fields['port'] ?? ''}`, 3, { event: e.type, time: stamp(e.ts), details: gist(e.fields) });
  for (const { count, ...x } of groups.values()) out.push({ ...x, fields: { ...x.fields, ...(count > 1 ? { count } : {}) } });
  return out;
}

/** The host's real root as seen from inside the service's sandbox, when we may look. */
export function hostRoot(): string {
  try {
    readdirSync('/proc/1/root/tmp');
    return '/proc/1/root';
  } catch {
    return '';
  }
}

export function hostFacts(now: number): Fields {
  const os = /^PRETTY_NAME="?([^"\n]*)/m.exec(readText('/etc/os-release') ?? '')?.[1] ?? 'Linux';
  return {
    system: os,
    kernel: readText('/proc/sys/kernel/osrelease')?.trim() ?? '',
    booted: stamp(now - Number(readText('/proc/uptime')?.split(' ')[0] ?? 0) * 1000),
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    processes: listPids().length,
  };
}

export const SOURCES: Record<string, (c: Context) => Observation[] | Promise<Observation[]>> = {
  logins: login, accounts: account, autostart, processes: running, files, packages, logs, alerts: known,
};

/** A source that fails is reported as a gap and never hides the others. */
export async function gather(c: Context, sources = SOURCES): Promise<Observation[]> {
  const out: Observation[] = [];
  for (const [name, source] of Object.entries(sources)) {
    try {
      out.push(...(await source(c)));
    } catch (e) {
      c.gaps.push(`${name}: ${(e as Error).message}`);
    }
  }
  return out;
}
