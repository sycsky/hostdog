import { rank, type Alert } from '../types.ts';
import { errorText } from '../util.ts';
import type { AgentResult } from './runner.ts';

const MAX_QUEUE = 50;
const HOUR = 3600_000;

export type Outcome = { ok: true; result: AgentResult } | { ok: false; error: string };

interface Job {
  alert: Alert;
  done: (o: Outcome) => void;
  timer: NodeJS.Timeout;
}

/** Runs one analysis at a time, most severe first, within an hourly budget. Every job gets exactly one outcome. */
export class Analyst {
  private readonly analyse: (alert: Alert) => Promise<AgentResult>;
  private readonly maxPerHour: number;
  private readonly maxWaitMs: number;
  private queue: Job[] = [];
  private started: number[] = [];
  private running = false;

  constructor(analyse: (alert: Alert) => Promise<AgentResult>, maxPerHour: number, maxWaitMs = 5 * 60_000) {
    this.analyse = analyse;
    this.maxPerHour = maxPerHour;
    this.maxWaitMs = maxWaitMs;
  }

  submit(alert: Alert): Promise<Outcome> {
    return new Promise((resolve) => {
      const job: Job = {
        alert,
        done: resolve,
        // An alert must not wait forever behind a slow Agent.
        timer: setTimeout(() => this.drop(job, 'waited too long in the queue'), this.maxWaitMs),
      };
      this.queue.push(job);
      this.queue.sort((a, b) => rank(b.alert.severity) - rank(a.alert.severity) || a.alert.ts - b.alert.ts);
      while (this.queue.length > MAX_QUEUE) this.drop(this.queue.at(-1)!, 'queue is full');
      void this.next();
    });
  }

  private drop(job: Job, error: string): void {
    this.queue = this.queue.filter((j) => j !== job);
    clearTimeout(job.timer);
    job.done({ ok: false, error });
  }

  private async next(): Promise<void> {
    if (this.running) return;
    this.running = true;
    try {
      for (let job = this.queue[0]; job; job = this.queue[0]) {
        const now = Date.now();
        this.started = this.started.filter((t) => t > now - HOUR);
        if (this.started.length >= this.maxPerHour) {
          this.drop(job, `hourly limit of ${this.maxPerHour} analyses reached`);
          continue;
        }
        this.started.push(now);
        this.queue.shift();
        clearTimeout(job.timer);
        try {
          job.done({ ok: true, result: await this.analyse(job.alert) });
        } catch (e) {
          job.done({ ok: false, error: errorText(e) });
        }
      }
    } finally {
      this.running = false;
    }
  }

  /** Resolves everything still waiting, so that shutting down does not swallow alerts. */
  stop(): void {
    for (const job of [...this.queue]) this.drop(job, 'hostdog is stopping');
  }
}
