import type { Collector, CollectorStatus, Emit, Fields } from '../types.ts';
import { BoundedMap, errorText, log, readText } from '../util.ts';
import { ESTABLISHED, isLoopback, isPrivate, LISTEN, pidsByInode, readSockets, type Socket } from './proc.ts';

/** Remembers which listening ports are normal for this host. */
export interface PortBaseline {
  /** False until the first pass has been recorded. */
  ready(): boolean;
  has(key: string): boolean;
  add(key: string): void;
  finish(): void;
}

export class NetworkCollector implements Collector {
  readonly name = 'network';
  private readonly intervalMs: number;
  private readonly baseline: PortBaseline;
  private readonly seen = new BoundedMap<string, true>(20_000);
  private timer: NodeJS.Timeout | undefined;
  private error = '';
  private listening = 0;

  constructor(intervalSec: number, baseline: PortBaseline) {
    this.intervalMs = intervalSec * 1000;
    this.baseline = baseline;
  }

  private owner(pid: number | undefined): Fields {
    if (pid === undefined) return {};
    const f: Fields = { pid };
    const comm = readText(`/proc/${pid}/comm`)?.trim();
    if (comm) f['comm'] = comm;
    const cmdline = readText(`/proc/${pid}/cmdline`)?.replaceAll('\0', ' ').trim();
    if (cmdline) f['cmdline'] = cmdline.slice(0, 1024);
    return f;
  }

  private poll(emit: Emit): void {
    const now = Date.now();
    const sockets = readSockets();
    const listeners = sockets.filter((s) => s.state === LISTEN);
    this.listening = listeners.length;
    const listenPorts = new Set(listeners.map((s) => s.localPort));

    const learning = !this.baseline.ready();
    const fresh: Array<[string, Socket]> = [];
    for (const s of listeners) {
      if (isLoopback(s.localIp)) continue;
      const key = `tcp/${s.localPort}/${s.uid}`;
      if (this.baseline.has(key)) continue;
      this.baseline.add(key);
      if (!learning) fresh.push(['net.listen', s]);
    }
    if (learning) this.baseline.finish();

    for (const s of sockets) {
      // A local port nobody listens on means this host opened the connection.
      if (s.state !== ESTABLISHED || listenPorts.has(s.localPort) || isPrivate(s.remoteIp)) continue;
      const key = `${s.remoteIp}/${s.remotePort}/${s.uid}`;
      if (this.seen.has(key)) continue;
      this.seen.set(key, true);
      fresh.push(['net.connect', s]);
    }

    const owners = pidsByInode(new Set(fresh.map(([, s]) => s.inode)));
    for (const [type, s] of fresh) {
      const where: Fields = type === 'net.listen' ? { port: s.localPort, address: s.localIp } : { remoteIp: s.remoteIp, remotePort: s.remotePort };
      emit({ ts: now, type, fields: { ...where, uid: s.uid, ...this.owner(owners.get(s.inode)) } });
    }
    this.error = '';
  }

  private safePoll(emit: Emit): void {
    try {
      this.poll(emit);
    } catch (e) {
      if (!this.error) log('error', `network collector: ${errorText(e)}`);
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
    return { name: this.name, state: 'ok', detail: `polling every ${this.intervalMs / 1000}s, ${this.listening} listening sockets` };
  }
}
