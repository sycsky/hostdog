import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, readSync, readdirSync, type Stats } from 'node:fs';
import { join } from 'node:path';
import type { Collector, CollectorStatus, Emit, Fields } from '../types.ts';
import { clip, errorText, log } from '../util.ts';

/** `*` matches within one path segment. */
export const DEFAULT_PATHS = [
  '/etc/passwd',
  '/etc/shadow',
  '/etc/group',
  '/etc/sudoers',
  '/etc/sudoers.d/*',
  '/etc/ssh/sshd_config',
  '/etc/ssh/sshd_config.d/*',
  '/etc/pam.d/*',
  '/etc/ld.so.preload',
  '/etc/profile',
  '/etc/profile.d/*',
  '/etc/bash.bashrc',
  '/etc/environment',
  '/etc/rc.local',
  '/etc/crontab',
  '/etc/cron.d/*',
  '/etc/cron.hourly/*',
  '/etc/cron.daily/*',
  '/etc/cron.weekly/*',
  '/etc/cron.monthly/*',
  '/var/spool/cron/crontabs/*',
  '/etc/systemd/system/*.service',
  '/etc/systemd/system/*.timer',
  '/etc/systemd/system/*.socket',
  '/etc/systemd/system/*.path',
  '/etc/systemd/system/*/*.conf',
  '/etc/hostdog/config.json',
  '/etc/hostdog/ui.json',
  '/etc/hostdog/rules.d/*',
];

/** Only a hash is kept for these: their content must never reach the database, an alert or the Agent. */
const SECRET = /^\/etc\/(shadow|gshadow|hostdog\/)/;
const KEYS = /\/authorized_keys2?$/;
const MAX_CONTENT = 64 * 1024;
const MAX_HASH = 4 * 1024 * 1024;
const MAX_DIFF = 2000;

export interface FileState {
  path: string;
  sha256: string;
  mode: number;
  uid: number;
  gid: number;
  /** Cheap change check, so unchanged files are not read again. */
  sig: string;
  content: string | null;
}

export interface FileBaseline {
  ready(): boolean;
  all(): FileState[];
  put(state: FileState): void;
  remove(path: string): void;
  finish(): void;
}

function expand(pattern: string): string[] {
  let found = [''];
  for (const segment of pattern.split('/').slice(1)) {
    if (!segment.includes('*')) {
      found = found.map((p) => `${p}/${segment}`);
      continue;
    }
    const re = new RegExp(`^${segment.split('*').map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*')}$`);
    found = found.flatMap((p) => {
      try {
        return readdirSync(p || '/').filter((n) => re.test(n)).map((n) => join(p || '/', n));
      } catch {
        return [];
      }
    });
  }
  return found;
}

function homes(): string[] {
  try {
    const dirs = readFileSync('/etc/passwd', 'utf8').split('\n').map((l) => l.split(':')[5] ?? '');
    return [...new Set(dirs)].filter((d) => d.startsWith('/') && d !== '/' && d !== '/nonexistent');
  } catch {
    return [];
  }
}

/** Replaces key material with type, fingerprint and comment. Lines that are not keys are never shown. */
export function describeKeys(text: string): string {
  const out: string[] = [];
  for (const line of text.split('\n')) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const m = /(?:^|\s)((?:ssh|ecdsa|sk)-[\w@.-]+)\s+([A-Za-z0-9+/=]+)(?:\s+(.*))?$/.exec(line);
    if (!m) {
      out.push('(unrecognised line)');
      continue;
    }
    const fingerprint = createHash('sha256').update(Buffer.from(m[2]!, 'base64')).digest('base64').replace(/=+$/, '');
    const options = line.slice(0, m.index).trim();
    out.push(`${options ? `[${clip(options, 200)}] ` : ''}${m[1]} SHA256:${fingerprint} ${clip(m[3] ?? '', 100)}`.trim());
  }
  return out.join('\n');
}

/** Lines in `after` that are not in `before`, counting repeats. */
export function newLines(before: string, after: string): string {
  const left = new Map<string, number>();
  for (const l of before.split('\n')) left.set(l, (left.get(l) ?? 0) + 1);
  const out: string[] = [];
  for (const l of after.split('\n')) {
    const n = left.get(l) ?? 0;
    if (n > 0) left.set(l, n - 1);
    else if (l.trim()) out.push(l);
  }
  return out.join('\n');
}

const signature = (s: Stats): string => [s.ino, s.size, s.mtimeMs, s.ctimeMs, s.mode, s.uid, s.gid].join('/');

type ReadResult = { state: FileState } | { error: string } | undefined;

/** Users control what sits at some of these paths: never follow links, block on a FIFO or read without a limit. */
function readState(path: string, sig: string): ReadResult {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code ?? '';
    return code === 'ENOENT' ? undefined : { error: code };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) return undefined;
    const buf = Buffer.alloc(Math.min(st.size, MAX_HASH));
    let n = 0;
    while (n < buf.length) {
      const got = readSync(fd, buf, n, buf.length - n, n);
      if (got === 0) break;
      n += got;
    }
    const data = buf.subarray(0, n);
    let content: string | null = null;
    if (!SECRET.test(path) && st.size <= MAX_CONTENT && !data.includes(0)) {
      const text = data.toString('utf8');
      content = KEYS.test(path) ? describeKeys(text) : text;
    }
    // Size is part of the hash because very large files are only read up to the limit.
    const sha256 = createHash('sha256').update(`${st.size}\n`).update(data).digest('hex');
    return { state: { path, sha256, mode: st.mode & 0o7777, uid: st.uid, gid: st.gid, sig, content } };
  } catch (e) {
    return { error: errorText(e) };
  } finally {
    closeSync(fd);
  }
}

export class FileCollector implements Collector {
  readonly name = 'files';
  private readonly intervalMs: number;
  private readonly patterns: string[];
  private readonly baseline: FileBaseline;
  private timer: NodeJS.Timeout | undefined;
  private error = '';
  private known: Map<string, FileState> | undefined;
  private readonly unreadable = new Set<string>();

  constructor(intervalSec: number, extraPaths: string[], baseline: FileBaseline) {
    this.intervalMs = intervalSec * 1000;
    this.patterns = [...DEFAULT_PATHS, ...extraPaths];
    this.baseline = baseline;
  }

  private targets(): string[] {
    const keys = homes().flatMap((h) => [`${h}/.ssh/authorized_keys`, `${h}/.ssh/authorized_keys2`]);
    return [...new Set([...this.patterns.flatMap(expand), ...keys])];
  }

  private poll(emit: Emit): void {
    const now = Date.now();
    const known = (this.known ??= new Map(this.baseline.all().map((s) => [s.path, s])));
    const learning = !this.baseline.ready();
    const present = new Set<string>();

    for (const path of this.targets()) {
      let st: Stats;
      try {
        st = lstatSync(path);
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code === 'EACCES') this.unreadable.add(path);
        continue;
      }
      if (!st.isFile()) continue;
      present.add(path);
      const old = known.get(path);
      const sig = signature(st);
      if (old?.sig === sig) continue;

      const r = readState(path, sig);
      if (!r) continue;
      if ('error' in r) {
        this.unreadable.add(path);
        continue;
      }
      this.unreadable.delete(path);
      const { state } = r;
      known.set(path, state);
      this.baseline.put(state);

      const changed = old
        ? [
            old.sha256 !== state.sha256 && 'content',
            old.mode !== state.mode && 'mode',
            (old.uid !== state.uid || old.gid !== state.gid) && 'owner',
          ].filter(Boolean)
        : [];
      if (old && changed.length === 0) continue; // only timestamps moved
      const fields: Fields = { path, mode: state.mode.toString(8).padStart(4, '0'), uid: state.uid, gid: state.gid };
      if (old) fields['changed'] = changed.join(',');
      if (state.content !== null) {
        const added = newLines(old?.content ?? '', state.content);
        // Rules see everything; people and the Agent get `added` clipped later on.
        if (added) fields['added'] = added;
        const removed = old?.content ? newLines(state.content, old.content) : '';
        if (removed) fields['removed'] = clip(removed, MAX_DIFF);
      }
      // On first sight there is nothing to compare with, so content rules look at the whole file.
      emit({ ts: now, type: old ? 'file.modified' : learning ? 'file.baseline' : 'file.created', fields });
    }

    for (const path of known.keys()) {
      if (present.has(path) || this.unreadable.has(path)) continue;
      known.delete(path);
      this.baseline.remove(path);
      emit({ ts: now, type: 'file.deleted', fields: { path } });
    }
    if (learning) this.baseline.finish();
    this.error = '';
  }

  private safePoll(emit: Emit): void {
    try {
      this.poll(emit);
    } catch (e) {
      if (!this.error) log('error', `file collector: ${errorText(e)}`);
      this.error = errorText(e);
    }
  }

  start(emit: Emit): void {
    this.safePoll(emit);
    this.timer = setInterval(() => this.safePoll(emit), this.intervalMs);
  }

  stop(): void {
    clearInterval(this.timer);
  }

  async once(emit: Emit): Promise<void> {
    this.safePoll(emit);
  }

  status(): CollectorStatus {
    if (this.error) return { name: this.name, state: 'down', detail: this.error };
    const watched = this.known?.size ?? 0;
    if (this.unreadable.size > 0)
      return { name: this.name, state: 'degraded', detail: `${watched} files watched, ${this.unreadable.size} unreadable (needs CAP_DAC_READ_SEARCH)` };
    return { name: this.name, state: 'ok', detail: `polling every ${this.intervalMs / 1000}s, ${watched} files` };
  }
}
