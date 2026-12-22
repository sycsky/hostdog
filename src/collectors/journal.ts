import { spawn, type ChildProcess } from 'node:child_process';
import { createInterface } from 'node:readline';
import type { Collector, CollectorStatus, Emit, HostEvent } from '../types.ts';
import { BoundedMap, log } from '../util.ts';

const TAGS = ['sshd', 'sshd-session', 'sudo', 'su', 'useradd', 'usermod', 'groupadd', 'gpasswd', 'passwd', 'chpasswd', 'hostdog-ui'];
const MAX_MESSAGE = 4096;

export interface JournalRecord {
  tag: string;
  /** Set by journald from the kernel, so the sender cannot fake it. */
  uid: number | undefined;
  /** Also set by journald. Only given for a system service. */
  unit?: string;
  message: string;
  ts: number;
}

// Usernames are attacker-controlled and may contain " from 1.2.3.4 port 22 ssh2".
// The greedy (.*) with an anchored tail always binds to the last, genuine address.
const SSH_AUTH = /^(Accepted|Failed) (\S+) for (invalid user )?(.*) from (\S+) port (\d+)(?: ssh2?(?::.*)?)?$/;
const SSH_CLOSED = /^(?:Connection (?:closed|reset) by|Disconnected from) (authenticating|invalid) user (.*) (\S+) port (\d+)(?: \[preauth\])?$/;
const SUDO_COMMAND = /^\s*(\S+) : (?:(.*?) ; )?TTY=(\S+) ; PWD=(.*?) ; USER=(\S+) ;(?: .*?;)? COMMAND=(.*)$/s;
const PAM_FAILURE = /^pam_unix\((sudo|su|su-l):auth\): authentication failure;.*? ruser=(\S*).*?(?: user=(\S+))?$/;

/** Parses auth messages. Keeps a little state so that one failed connection is counted once. */
export class AuthParser {
  private readonly failedConnections = new BoundedMap<string, true>(10_000);

  parse(r: JournalRecord): HostEvent[] {
    const msg = r.message.slice(0, MAX_MESSAGE);
    const ev = (type: string, fields: HostEvent['fields']): HostEvent[] => [{ ts: r.ts, type, fields }];

    if (r.tag === 'sshd' || r.tag === 'sshd-session') {
      const auth = SSH_AUTH.exec(msg);
      const closed = auth ? null : SSH_CLOSED.exec(msg);
      if (!auth && !closed) return [];
      // sshd reports authentication results as root. Anyone else writing these lines is forging them.
      if (r.uid !== 0) return ev('log.forged', { tag: r.tag, uid: r.uid ?? -1, message: msg });
      if (auth) {
        const [, result, method = '', invalid, user = '', ip = '', port = ''] = auth;
        if (result === 'Accepted') return ev('ssh.accepted', { user, ip, method });
        this.failedConnections.set(`${ip}:${port}`, true);
        return ev('ssh.failed', { user, ip, method, validUser: !invalid });
      }
      const [, kind, user = '', ip = '', port = ''] = closed!;
      // Key-only servers never log "Failed password"; the dropped connection is the only trace.
      if (this.failedConnections.has(`${ip}:${port}`)) return [];
      this.failedConnections.set(`${ip}:${port}`, true);
      return ev('ssh.failed', { user, ip, method: 'none', validUser: kind !== 'invalid' });
    }

    if (r.tag === 'hostdog-ui') return r.unit === 'hostdog-ui.service' && msg.includes('wrong password for the page') ? ev('page.login_failed', { message: msg }) : [];

    const pam = PAM_FAILURE.exec(msg);
    if (pam) return ev('priv.failed', { tool: pam[1]!, user: pam[2] || pam[3] || 'unknown', reason: 'authentication failure' });

    if (r.tag === 'sudo') {
      const m = SUDO_COMMAND.exec(msg);
      if (!m) return [];
      const [, user = '', note = '', tty = '', cwd = '', target = '', command = ''] = m;
      if (/NOT in sudoers|command not allowed/i.test(note)) return ev('priv.denied', { tool: 'sudo', user, target, command, reason: note });
      if (note) return []; // "3 incorrect password attempts": PAM already reported these
      return ev('sudo.command', { user, target, tty, cwd, command });
    }

    if (r.uid !== 0) return [];
    if (r.tag === 'useradd') {
      const m = /^new user: name=([^,]+), UID=(\d+)/.exec(msg);
      if (m) return ev('user.created', { user: m[1]!, newUid: Number(m[2]) });
    }
    const add = /^add '([^']+)' to group '([^']+)'/.exec(msg) ?? /^(?:user |members? )(\S+) added by \S+ to group (\S+)/.exec(msg);
    if (add) return ev('user.group_added', { user: add[1]!, group: add[2]! });
    const pw = /password changed for (\S+)$/.exec(msg);
    if (pw) return ev('user.password_changed', { user: pw[1]!, tool: r.tag });
    return [];
  }
}

export function parseJournalLine(line: string): (JournalRecord & { cursor: string }) | undefined {
  let j: Record<string, unknown>;
  try {
    j = JSON.parse(line) as Record<string, unknown>;
  } catch {
    return undefined;
  }
  // journald encodes messages with unusual bytes as an array of numbers.
  const raw = j['MESSAGE'];
  const message = typeof raw === 'string' ? raw : Array.isArray(raw) ? Buffer.from(raw as number[]).toString('utf8') : undefined;
  if (message === undefined) return undefined;
  const uid = j['_UID'] === undefined ? undefined : Number(j['_UID']);
  return {
    tag: String(j['SYSLOG_IDENTIFIER'] ?? ''),
    uid,
    ...(typeof j['_SYSTEMD_UNIT'] === 'string' ? { unit: j['_SYSTEMD_UNIT'] } : {}),
    message,
    ts: Math.floor(Number(j['__REALTIME_TIMESTAMP'] ?? Date.now() * 1000) / 1000),
    cursor: String(j['__CURSOR'] ?? ''),
  };
}

export interface CursorStore {
  load(): string | undefined;
  save(cursor: string): void;
}

export class JournalCollector implements Collector {
  readonly name = 'journal';
  private readonly parser = new AuthParser();
  private readonly cursor: CursorStore | undefined;
  private child: ChildProcess | undefined;
  private timer: NodeJS.Timeout | undefined;
  private stopped = false;
  private failures = 0;
  private state: CollectorStatus['state'] = 'ok';
  private detail = 'not started';
  /** Followed the journal for a while at least once, so a later failure means something changed. */
  private worked = false;
  private denied = false;

  constructor(cursor?: CursorStore) {
    this.cursor = cursor;
  }

  private static args(...extra: string[]): string[] {
    return ['--system', '-o', 'json', '--no-pager', ...TAGS.flatMap((t) => ['-t', t]), ...extra];
  }

  /** Runs journalctl and feeds its lines to `emit`. Resolves when it exits. */
  private run(args: string[], emit: Emit): Promise<{ code: number | null; stderr: string }> {
    return new Promise((resolve) => {
      const child = spawn('journalctl', args, { stdio: ['ignore', 'pipe', 'pipe'] });
      this.child = child;
      let stderr = '';
      child.stderr.on('data', (d: Buffer) => {
        stderr = (stderr + d.toString()).slice(-2000);
        if (/not seeing messages from other users|No journal files were opened|Permission denied/i.test(stderr)) {
          this.denied = true;
          this.state = 'degraded';
          this.detail = 'no permission to read the system journal (needs group systemd-journal or adm)';
        }
      });
      const lines = createInterface({ input: child.stdout });
      lines.on('line', (line) => {
        const rec = parseJournalLine(line);
        if (!rec) return;
        for (const ev of this.parser.parse(rec)) emit(ev);
        // Saved after handling: a crash repeats an event rather than losing it.
        if (rec.cursor) this.cursor?.save(rec.cursor);
      });
      child.on('error', (e) => resolve({ code: -1, stderr: e.message }));
      child.on('close', (code) => resolve({ code, stderr }));
    });
  }

  start(emit: Emit): void {
    this.stopped = false;
    const saved = this.cursor?.load();
    const from = saved ? [`--after-cursor=${saved}`] : ['-n', '0'];
    const startedAt = Date.now();
    this.denied = false;
    if (this.failures === 0) this.detail = 'starting';
    // journalctl fails within moments when it cannot read the journal, so only then call it working.
    const settled = setTimeout(() => {
      if (this.denied) return;
      this.worked = true;
      this.state = 'ok';
      this.detail = 'following the system journal';
    }, 2000);
    void this.run(JournalCollector.args('-f', ...from), emit).then(({ code, stderr }) => {
      clearTimeout(settled);
      if (this.stopped) return;
      if (Date.now() - startedAt > 60_000) this.failures = 0;
      this.failures++;
      if (this.denied && !this.worked) {
        // Never had access: a setup problem, shown by "status" and "doctor", not an attack.
        this.timer = setTimeout(() => this.start(emit), 5 * 60_000);
        return;
      }
      this.state = 'down';
      this.detail = `journalctl exited (${code}): ${stderr.trim().split('\n').at(-1) ?? ''}`;
      log('warn', this.detail);
      // Someone may have stopped it on purpose, so this is an event in its own right.
      emit({ ts: Date.now(), type: 'self.collector_down', fields: { collector: this.name, detail: this.detail } });
      // A cursor from a rotated or wiped journal is rejected; do not retry it forever.
      if (saved && this.failures >= 3) this.cursor?.save('');
      this.timer = setTimeout(() => this.start(emit), Math.min(60_000, 1000 * 2 ** this.failures));
    });
  }

  stop(): void {
    this.stopped = true;
    clearTimeout(this.timer);
    this.child?.kill();
  }

  async once(emit: Emit): Promise<void> {
    this.detail = 'read the last 24 hours';
    const { code, stderr } = await this.run(JournalCollector.args('--since=-24h'), emit);
    if (code !== 0 && this.state === 'ok') {
      this.state = 'down';
      this.detail = stderr.trim() || `journalctl exited with ${code}`;
    }
  }

  status(): CollectorStatus {
    return { name: this.name, state: this.state, detail: this.detail };
  }
}
