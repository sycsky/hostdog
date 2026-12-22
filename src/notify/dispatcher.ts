import type { ChannelConfig } from '../config.ts';
import type { Message } from '../format.ts';
import type { Store } from '../store.ts';
import { rank, type Severity } from '../types.ts';
import { errorText, log } from '../util.ts';
import { channelKey, send as sendNow } from './channels.ts';

const WINDOW_MS = 10 * 60_000;
/** Critical alerts have their own allowance, so a flood of lesser alerts cannot crowd them out. */
const LIMIT = { critical: 30, other: 15 };
const GIVE_UP_MS = 24 * 3600_000;

export type Send = (c: ChannelConfig, m: Message) => Promise<void>;

/** Queues messages in the database and delivers them with retries, so a network outage delays alerts but does not lose them. */
export class Dispatcher {
  private readonly channels: Map<string, ChannelConfig>;
  private readonly store: Store;
  private readonly send: Send;
  private readonly onLimited: (count: number, minutes: number) => Message;
  private readonly sent: Record<'critical' | 'other', number[]> = { critical: [], other: [] };
  private dropped = 0;
  private droppedSince = 0;
  private readonly busy = new Set<string>();
  private timer: NodeJS.Timeout | undefined;

  constructor(channels: ChannelConfig[], store: Store, onLimited: (count: number, minutes: number) => Message, send: Send = sendNow) {
    this.channels = new Map(channels.map((c, i) => [channelKey(c, i), c]));
    this.store = store;
    this.onLimited = onLimited;
    this.send = send;
  }

  start(): void {
    this.store.keepChannels([...this.channels.keys()]);
    this.timer = setInterval(() => void this.tick(), 5000);
    void this.tick();
  }
  stop(): void {
    clearInterval(this.timer);
  }

  private allow(severity: Severity, now: number): boolean {
    const bucket = rank(severity) >= rank('critical') ? 'critical' : 'other';
    this.sent[bucket] = this.sent[bucket].filter((t) => t > now - WINDOW_MS);
    if (this.sent[bucket].length >= LIMIT[bucket]) return false;
    this.sent[bucket].push(now);
    return true;
  }

  /** Returns false when rate limiting held the message back. */
  notify(m: Message, now = Date.now()): boolean {
    if (!this.allow(m.severity, now)) {
      if (this.dropped++ === 0) this.droppedSince = now;
      return false;
    }
    this.enqueue(m, now);
    return true;
  }

  private enqueue(m: Message, now: number): void {
    // stdout is the log of last resort: under systemd it ends up in the journal.
    process.stdout.write(`${m.title}\n${m.text}\n\n`);
    const body = JSON.stringify(m);
    for (const key of this.channels.keys()) this.store.enqueue(key, body, rank(m.severity), now);
    void this.drainAll(now);
  }

  async tick(now = Date.now()): Promise<void> {
    if (this.dropped > 0 && now - this.droppedSince >= WINDOW_MS) {
      const n = this.dropped;
      this.dropped = 0;
      this.enqueue(this.onLimited(n, WINDOW_MS / 60_000), now);
    }
    await this.drainAll(now);
  }

  /** Channels are independent: a slow or broken one does not delay the others. */
  private async drainAll(now: number): Promise<void> {
    await Promise.all([...this.channels].map(([key, c]) => this.drain(key, c, now)));
  }

  private async drain(key: string, channel: ChannelConfig, now: number): Promise<void> {
    if (this.busy.has(key)) return; // the running loop also picks up new messages
    this.busy.add(key);
    try {
      for (;;) {
        const at = Math.max(now, Date.now());
        const row = this.store.nextDue(key, at);
        if (!row) return;
        if (at - row.created > GIVE_UP_MS) {
          log('warn', `${key}: giving up on a message after 24 hours`);
          this.store.delivered(row.id);
          continue;
        }
        try {
          await this.send(channel, JSON.parse(row.message) as Message);
          this.store.delivered(row.id);
        } catch (e) {
          const wait = Math.min(15 * 60_000, 5000 * 3 ** row.attempts);
          this.store.retryAt(row.id, at + wait);
          log('warn', `alert delivery failed, retrying in ${wait / 1000}s: ${errorText(e)}`);
          return; // try the rest on the next tick instead of hammering a broken service
        }
      }
    } finally {
      this.busy.delete(key);
    }
  }
}
