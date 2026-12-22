import { chmodSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import type { DatabaseSync as Database } from 'node:sqlite';
import type { CursorStore } from './collectors/journal.ts';
import type { FileBaseline, FileState } from './collectors/files.ts';
import type { PortBaseline } from './collectors/network.ts';
import type { DedupeStore } from './engine.ts';
import type { Alert, AlertStatus, Analysis, HostEvent } from './types.ts';

// node:sqlite prints an "experimental" warning on Node 22. Hide that one and keep the rest.
const emitWarning = process.emitWarning.bind(process);
process.emitWarning = ((warning: string | Error, ...rest: unknown[]) => {
  if (String(warning).includes('SQLite is an experimental feature')) return;
  (emitWarning as (...a: unknown[]) => void)(warning, ...rest);
}) as typeof process.emitWarning;
const { DatabaseSync } = await import('node:sqlite');

const SCHEMA = `
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dedupe (key TEXT PRIMARY KEY, ts INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS known (key TEXT PRIMARY KEY, ts INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS files (
  path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, mode INTEGER NOT NULL, uid INTEGER NOT NULL, gid INTEGER NOT NULL,
  sig TEXT NOT NULL, content TEXT
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, type TEXT NOT NULL, fields TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY, ts INTEGER NOT NULL, rule TEXT NOT NULL, severity TEXT NOT NULL, status TEXT NOT NULL,
  body TEXT NOT NULL, analysis TEXT
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts (ts);
CREATE TABLE IF NOT EXISTS outbox (
  id INTEGER PRIMARY KEY, channel TEXT NOT NULL, message TEXT NOT NULL, created INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, next INTEGER NOT NULL, priority INTEGER NOT NULL
);
`;

export interface StoredAlert {
  alert: Alert;
  status: AlertStatus;
  analysis: Analysis | undefined;
}

export interface OutboxRow {
  id: number;
  channel: string;
  message: string;
  created: number;
  attempts: number;
}

type Row = Record<string, unknown>;

export class Store {
  private readonly db: Database;

  constructor(dir: string | ':memory:', readOnly = false) {
    if (dir === ':memory:') {
      this.db = new DatabaseSync(':memory:');
    } else {
      const file = join(dir, 'hostdog.db');
      if (!readOnly) mkdirSync(dir, { recursive: true, mode: 0o700 });
      this.db = new DatabaseSync(file, { readOnly });
      if (!readOnly) {
        chmodSync(file, 0o600);
        this.db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;');
      }
    }
    this.db.exec('PRAGMA busy_timeout = 5000;');
    if (!readOnly) this.db.exec(SCHEMA);
  }

  close(): void {
    this.db.close();
  }

  getKv(key: string): string | undefined {
    return (this.db.prepare('SELECT value FROM kv WHERE key = ?').get(key) as Row | undefined)?.['value'] as string | undefined;
  }
  setKv(key: string, value: string): void {
    this.db.prepare('INSERT INTO kv VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value').run(key, value);
  }

  readonly cursor: CursorStore = {
    load: () => this.getKv('journal.cursor') || undefined,
    save: (c) => this.setKv('journal.cursor', c),
  };

  readonly dedupe: DedupeStore = {
    get: (key) => (this.db.prepare('SELECT ts FROM dedupe WHERE key = ?').get(key) as Row | undefined)?.['ts'] as number | undefined,
    set: (key, ts) => {
      this.db.prepare('INSERT INTO dedupe VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET ts = excluded.ts').run(key, ts);
    },
  };

  /** Records a value and says whether it was new. */
  learn(key: string, ts: number): boolean {
    return Number(this.db.prepare('INSERT OR IGNORE INTO known VALUES (?, ?)').run(key, ts).changes) > 0;
  }

  readonly ports: PortBaseline = {
    ready: () => this.getKv('ports.ready') === '1',
    has: (key) => this.db.prepare('SELECT 1 FROM known WHERE key = ?').get(key) !== undefined,
    add: (key) => void this.learn(key, Date.now()),
    finish: () => this.setKv('ports.ready', '1'),
  };

  readonly files: FileBaseline = {
    ready: () => this.getKv('files.ready') === '1',
    all: () => this.db.prepare('SELECT * FROM files').all() as unknown as FileState[],
    put: (s) => {
      this.db
        .prepare('INSERT OR REPLACE INTO files (path, sha256, mode, uid, gid, sig, content) VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(s.path, s.sha256, s.mode, s.uid, s.gid, s.sig, s.content);
    },
    remove: (path) => void this.db.prepare('DELETE FROM files WHERE path = ?').run(path),
    finish: () => this.setKv('files.ready', '1'),
  };

  addEvent(ev: HostEvent): void {
    this.db.prepare('INSERT INTO events (ts, type, fields) VALUES (?, ?, ?)').run(ev.ts, ev.type, JSON.stringify(ev.fields));
  }

  /** The newest events since `ts`, oldest first. */
  eventsSince(ts: number, limit = 2000): HostEvent[] {
    return (this.db.prepare('SELECT ts, type, fields FROM events WHERE ts >= ? ORDER BY id DESC LIMIT ?').all(ts, limit) as Row[])
      .map((r) => ({ ts: r['ts'] as number, type: r['type'] as string, fields: JSON.parse(r['fields'] as string) as HostEvent['fields'] }))
      .reverse();
  }

  addAlert(a: Alert, status: AlertStatus): void {
    this.db
      .prepare('INSERT INTO alerts (id, ts, rule, severity, status, body) VALUES (?, ?, ?, ?, ?, ?)')
      .run(a.id, a.ts, a.ruleId, a.severity, status, JSON.stringify(a));
  }
  setAlertStatus(id: string, status: AlertStatus): void {
    this.db.prepare('UPDATE alerts SET status = ? WHERE id = ?').run(status, id);
  }
  setAnalysis(id: string, analysis: Analysis): void {
    this.db.prepare('UPDATE alerts SET analysis = ? WHERE id = ?').run(JSON.stringify(analysis), id);
  }

  private static alert(r: Row): StoredAlert {
    return {
      alert: JSON.parse(r['body'] as string) as Alert,
      status: r['status'] as AlertStatus,
      analysis: r['analysis'] ? (JSON.parse(r['analysis'] as string) as Analysis) : undefined,
    };
  }
  recentAlerts(limit: number): StoredAlert[] {
    return (this.db.prepare('SELECT * FROM alerts ORDER BY ts DESC LIMIT ?').all(limit) as Row[]).map(Store.alert);
  }
  alertsSince(ts: number): StoredAlert[] {
    return (this.db.prepare('SELECT * FROM alerts WHERE ts >= ? ORDER BY ts').all(ts) as Row[]).map(Store.alert);
  }
  pendingAlerts(): StoredAlert[] {
    return (this.db.prepare("SELECT * FROM alerts WHERE status = 'pending' ORDER BY ts").all() as Row[]).map(Store.alert);
  }

  enqueue(channel: string, message: string, priority: number, now: number): void {
    this.db
      .prepare('INSERT INTO outbox (channel, message, created, next, priority) VALUES (?, ?, ?, ?, ?)')
      .run(channel, message, now, now, priority);
  }
  /** The next message to send: most severe first, then oldest. */
  nextDue(channel: string, now: number): OutboxRow | undefined {
    return this.db
      .prepare('SELECT id, channel, message, created, attempts FROM outbox WHERE channel = ? AND next <= ? ORDER BY priority DESC, id LIMIT 1')
      .get(channel, now) as unknown as OutboxRow | undefined;
  }
  /** Forgets messages for channels that are no longer configured. */
  keepChannels(keys: string[]): void {
    this.db.prepare('DELETE FROM outbox WHERE channel NOT IN (SELECT value FROM json_each(?))').run(JSON.stringify(keys));
  }
  delivered(id: number): void {
    this.db.prepare('DELETE FROM outbox WHERE id = ?').run(id);
  }
  retryAt(id: number, ts: number): void {
    this.db.prepare('UPDATE outbox SET attempts = attempts + 1, next = ? WHERE id = ?').run(ts, id);
  }
  outboxSize(): number {
    return (this.db.prepare('SELECT count(*) AS n FROM outbox').get() as Row)['n'] as number;
  }

  prune(olderThan: number): void {
    this.db.prepare('DELETE FROM events WHERE ts < ?').run(olderThan);
    this.db.prepare('DELETE FROM alerts WHERE ts < ?').run(olderThan);
    this.db.prepare('DELETE FROM dedupe WHERE ts < ?').run(olderThan);
  }
}
