import { readFileSync, readlinkSync } from 'node:fs';
import type { Collector, CollectorStatus, Emit, Fields } from '../types.ts';
import { log, errorText } from '../util.ts';
import { ESTABLISHED, isLoopback, listPids, readSockets } from './proc.ts';

const SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'ash', 'fish', 'csh', 'tcsh', 'busybox']);
const MAX_CMDLINE = 8192;

interface Proc {
  pid: number;
  ppid: number;
  start: string;
  comm: string;
  cmdline: string;
}

function readProc(pid: number): Proc | undefined {
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
    // comm may itself contain spaces and parentheses, so split at the last ")".
    const close = stat.lastIndexOf(')');
    const rest = stat.slice(close + 2).split(' ');
    const cmdline = readFileSync(`/proc/${pid}/cmdline`, 'utf8').replace(/\0+$/, '').replace(/[\0\r\n]+/g, ' ');
    return {
      pid,
      ppid: Number(rest[1]),
      start: rest[19] ?? '',
      comm: stat.slice(stat.indexOf('(') + 1, close),
      cmdline: cmdline.slice(0, MAX_CMDLINE),
    };
  } catch {
    return undefined; // already gone
  }
}

const link = (path: string): string | undefined => {
  try {
    return readlinkSync(path);
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === 'EACCES' ? '' : undefined;
  }
};

export class ProcessCollector implements Collector {
  readonly name = 'process';
  private readonly intervalMs: number;
  private timer: NodeJS.Timeout | undefined;
  private known = new Map<number, Proc>();
  private readonly reportedSockets = new Set<string>();
  private hidden = 0;
  private error = '';

  constructor(intervalSec: number) {
    this.intervalMs = intervalSec * 1000;
  }

  private details(p: Proc, table: Map<number, Proc>): Fields {
    const f: Fields = { pid: p.pid, ppid: p.ppid, comm: p.comm, cmdline: p.cmdline };
    const exe = link(`/proc/${p.pid}/exe`);
    if (exe === '') this.hidden++;
    if (exe) f['exe'] = exe;
    const cwd = link(`/proc/${p.pid}/cwd`);
    if (cwd) f['cwd'] = cwd;
    try {
      const m = /^Uid:\s+(\d+)\s+(\d+)/m.exec(readFileSync(`/proc/${p.pid}/status`, 'utf8'));
      if (m) {
        f['uid'] = Number(m[1]);
        f['euid'] = Number(m[2]);
      }
    } catch {
      // exited meanwhile
    }
    const parent = table.get(p.ppid);
    if (parent) {
      f['parentComm'] = parent.comm;
      f['parentCmdline'] = parent.cmdline.slice(0, 1024);
    }
    return f;
  }

  /** A shell whose stdin or stdout is a TCP connection is the signature of a reverse or bind shell. */
  private shellSocket(p: Proc): string | undefined {
    for (const fd of [0, 1]) {
      const inode = /^socket:\[(\d+)\]$/.exec(link(`/proc/${p.pid}/fd/${fd}`) ?? '')?.[1];
      if (!inode) continue;
      // Read through the process, so shells inside containers are matched against their own network namespace.
      const s = readSockets(`/proc/${p.pid}/net`).find((x) => x.inode === inode && x.state === ESTABLISHED);
      if (s && !isLoopback(s.remoteIp)) return `${s.remoteIp}:${s.remotePort}`;
    }
    return undefined;
  }

  private poll(emit: Emit): void {
    const now = Date.now();
    const table = new Map<number, Proc>();
    for (const pid of listPids()) {
      const p = readProc(pid);
      if (p && p.pid !== 2 && p.ppid !== 2) table.set(pid, p); // 2 is kthreadd, the parent of kernel threads
    }
    this.hidden = 0;
    for (const p of table.values()) {
      const old = this.known.get(p.pid);
      // cmdline and comm change on exec, which start time alone would miss.
      if (!old || old.start !== p.start || old.cmdline !== p.cmdline || old.comm !== p.comm)
        emit({ ts: now, type: 'process.start', fields: this.details(p, table) });

      if (SHELLS.has(p.comm.replace(/^-/, ''))) {
        const key = `${p.pid}/${p.start}`;
        const remote = this.reportedSockets.has(key) ? undefined : this.shellSocket(p);
        if (remote) {
          this.reportedSockets.add(key);
          emit({ ts: now, type: 'process.shell_socket', fields: { ...this.details(p, table), remote } });
        }
      }
    }
    for (const key of this.reportedSockets) {
      const [pid, start] = key.split('/');
      if (table.get(Number(pid))?.start !== start) this.reportedSockets.delete(key);
    }
    this.known = table;
    this.error = '';
  }

  private safePoll(emit: Emit): void {
    try {
      this.poll(emit);
    } catch (e) {
      if (!this.error) log('error', `process collector: ${errorText(e)}`);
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
    // Another user's /proc/<pid>/exe is only readable with CAP_SYS_PTRACE.
    if (link('/proc/1/exe') === '')
      return { name: this.name, state: 'degraded', detail: "cannot inspect other users' processes (needs CAP_SYS_PTRACE)" };
    return { name: this.name, state: 'ok', detail: `polling every ${this.intervalMs / 1000}s, ${this.known.size} processes` };
  }
}
