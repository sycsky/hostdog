import { createHash } from 'node:crypto';
import { redact } from '../redact.ts';
import type { Store } from '../store.ts';
import type { Fields } from '../types.ts';
import { cleanText, clip } from '../util.ts';
import { DAY, gather, hostFacts, hostRoot, SECTIONS, type Context, type Observation, type SectionName } from './sources.ts';

export interface Item {
  /** Short name the Agent uses to point at this, such as "process7". */
  id: string;
  section: SectionName;
  /** The same thing has the same key in every inspection. */
  key: string;
  /** Not seen in earlier inspections. Never set in the first one. */
  fresh: boolean;
  fields: Fields;
}

export interface Snapshot {
  ts: number;
  host: Fields;
  items: Item[];
  /** Entries per section that did not fit. */
  omitted: Partial<Record<SectionName, number>>;
  gaps: string[];
}

const LIMIT: Record<SectionName, number> = { login: 90, account: 40, autostart: 90, process: 110, network: 70, file: 70, package: 50, log: 20, alert: 50 };
/** About 25,000 tokens, which every current model can read with room to spare. */
const MAX_CHARS = 80_000;
const MAX_VALUE = 420;
/** Something that was away for this long counts as new again. */
const FORGET = 30 * DAY;

type History = Record<string, number>;
const HISTORY = 'inspection.items';

const keyOf = (o: Observation): string => createHash('sha256').update(`${o.section}\n${o.identity}`).digest('base64url').slice(0, 12);

/** Masks secrets, removes control characters and cuts. In this order, so a cut cannot hide a secret from the mask. */
function safe(fields: Fields): Fields {
  return Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, typeof v === 'string' ? clip(cleanText(redact(v)).replace(/\s*\n\s*/g, ' ⏎ '), MAX_VALUE) : v]));
}

/** Orders, masks and cuts what was seen, and marks what is new since the last inspection. */
export function compose(seen: Observation[], history: History | undefined, base: Pick<Snapshot, 'ts' | 'host' | 'gaps'>): Snapshot {
  const omitted: Snapshot['omitted'] = {};
  const rows = new Map<SectionName, Array<{ key: string; fresh: boolean; fields: Fields; size: number }>>();
  for (const section of SECTIONS) {
    const list = seen
      .filter((o) => o.section === section)
      .map((o) => {
        const key = keyOf(o);
        const fresh = history !== undefined && history[key] === undefined;
        return { key, fresh, order: o.weight + (fresh ? 2 : 0), fields: o.fields };
      })
      .sort((a, b) => b.order - a.order);
    if (list.length > LIMIT[section]) omitted[section] = list.length - LIMIT[section];
    rows.set(section, list.slice(0, LIMIT[section]).map(({ key, fresh, fields }) => {
      const f = safe(fields);
      return { key, fresh, fields: f, size: JSON.stringify(f).length + 40 };
    }));
  }
  let size = [...rows.values()].flat().reduce((n, r) => n + r.size, 0);
  while (size > MAX_CHARS) {
    // The section that takes the most room gives up its least important entry.
    const [section, list] = [...rows].sort((a, b) => b[1].reduce((n, r) => n + r.size, 0) - a[1].reduce((n, r) => n + r.size, 0))[0]!;
    size -= list.pop()!.size;
    omitted[section] = (omitted[section] ?? 0) + 1;
  }
  return { ...base, omitted, items: [...rows].flatMap(([section, list]) => list.map(({ key, fresh, fields }, i) => ({ id: `${section}${i + 1}`, section, key, fresh, fields }))) };
}

const readHistory = (store: Store): History | undefined => {
  const raw = store.getKv(HISTORY);
  return raw ? (JSON.parse(raw) as History) : undefined;
};

export interface Look {
  snapshot: Snapshot;
  /** Every key seen, including those cut from the snapshot. */
  keys: string[];
}

export async function look(store: Store, now = Date.now(), collect: (c: Context) => Promise<Observation[]> = gather): Promise<Look> {
  const gaps: string[] = [];
  const seen = await collect({ now, since: now - DAY, store, root: hostRoot(), gaps });
  return { snapshot: compose(seen, readHistory(store), { ts: now, host: safe(hostFacts(now)), gaps: gaps.map((g) => clip(cleanText(redact(g)), 300)) }), keys: seen.map(keyOf) };
}

/** Called only after a successful inspection, so that nothing is taken for known before it was looked at. */
export function remember(store: Store, keys: string[], now: number): void {
  const history = Object.fromEntries(Object.entries(readHistory(store) ?? {}).filter(([, ts]) => now - ts < FORGET));
  for (const k of keys) history[k] = now;
  store.setKv(HISTORY, JSON.stringify(history));
}
