import { randomBytes } from 'node:crypto';
import { excerpt, type CompiledRule } from './rules.ts';
import type { Alert, Fields, HostEvent } from './types.ts';
import { BoundedMap } from './util.ts';

const MAX_KEYS = 50_000;
const DEFAULT_DEDUPE_SEC = 3600;

export interface DedupeStore {
  get(key: string): number | undefined;
  set(key: string, ts: number): void;
}

const groupKey = (id: string, by: string[], f: Fields): string => JSON.stringify([id, ...by.map((k) => f[k] ?? null)]);

/** Turns events into alerts: matching, thresholds, sequences and de-duplication. No I/O of its own. */
export class Engine {
  private readonly rules: CompiledRule[];
  private readonly dedupe: DedupeStore;
  private readonly hits = new BoundedMap<string, number[]>(MAX_KEYS);
  private readonly history = new BoundedMap<string, number[]>(MAX_KEYS);
  private readonly hidden = new BoundedMap<string, number>(MAX_KEYS);

  constructor(rules: CompiledRule[], dedupe: DedupeStore) {
    this.rules = rules;
    this.dedupe = dedupe;
  }

  private static push(map: BoundedMap<string, number[]>, key: string, ts: number, windowSec: number, keep: number): number {
    const recent = (map.get(key) ?? []).filter((t) => t > ts - windowSec * 1000);
    recent.push(ts);
    // Never keep more timestamps than the rule can need.
    if (recent.length > keep) recent.splice(0, recent.length - keep);
    map.set(key, recent);
    return recent.length;
  }

  /** Fills in what `alert` matched, looking only at the given (redacted) copy of the event. */
  explain(alert: Alert, safe: HostEvent): Alert {
    const rule = this.rules.find((r) => r.id === alert.ruleId);
    const matched = rule && excerpt(rule, safe.fields);
    return { ...alert, event: safe, ...(matched ? { matched } : {}) };
  }

  process(ev: HostEvent): Alert[] {
    const alerts: Alert[] = [];
    for (const rule of this.rules) {
      if (!rule.event.includes(ev.type) || !rule.test(ev.fields)) continue;

      if (rule.after) {
        const key = groupKey(rule.id, rule.after.groupBy, ev.fields);
        const since = ev.ts - rule.after.windowSec * 1000;
        const seen = (this.history.get(key) ?? []).filter((t) => t > since).length;
        if (seen < rule.after.count) continue;
      }

      let count = 1;
      if (rule.threshold) {
        const { groupBy, windowSec, count: need } = rule.threshold;
        const key = groupKey(rule.id, groupBy, ev.fields);
        count = Engine.push(this.hits, key, ev.ts, windowSec, need);
        if (count < need) continue;
        this.hits.delete(key);
      }

      const key = groupKey(rule.id, rule.dedupeBy ?? rule.threshold?.groupBy ?? [], ev.fields);
      const last = this.dedupe.get(key);
      if (last !== undefined && ev.ts - last < (rule.dedupeSec ?? DEFAULT_DEDUPE_SEC) * 1000 && ev.ts >= last) {
        this.hidden.set(key, (this.hidden.get(key) ?? 0) + 1);
        continue;
      }
      this.dedupe.set(key, ev.ts);
      const alert: Alert = {
        id: randomBytes(4).toString('hex'),
        ts: ev.ts,
        ruleId: rule.id,
        severity: rule.severity,
        title: rule.title,
        event: ev,
        count,
        suppressed: this.hidden.get(key) ?? 0,
      };
      this.hidden.delete(key);
      if (rule.advice) alert.advice = rule.advice;
      if (rule.mitre) alert.mitre = rule.mitre;
      alerts.push(alert);
    }

    // Recorded after matching, so an event never counts as its own predecessor.
    for (const rule of this.rules) {
      if (rule.after?.event === ev.type)
        Engine.push(this.history, groupKey(rule.id, rule.after.groupBy, ev.fields), ev.ts, rule.after.windowSec, rule.after.count);
    }
    return alerts;
  }
}
