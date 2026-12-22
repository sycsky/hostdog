import { fstatSync, readFileSync } from 'node:fs';

/** Map with a size cap. The oldest entry goes first, so a flood of keys cannot exhaust memory. */
export class BoundedMap<K, V> {
  private readonly map = new Map<K, V>();
  private readonly max: number;
  constructor(max: number) {
    this.max = max;
  }
  get(key: K): V | undefined {
    return this.map.get(key);
  }
  has(key: K): boolean {
    return this.map.has(key);
  }
  set(key: K, value: V): void {
    this.map.delete(key);
    this.map.set(key, value);
    if (this.map.size > this.max) this.map.delete(this.map.keys().next().value as K);
  }
  delete(key: K): void {
    this.map.delete(key);
  }
  get size(): number {
    return this.map.size;
  }
}

/** Drop control, zero-width and bidi characters, so hostile text cannot forge lines or reorder what people see. */
export function cleanText(s: string): string {
  return s
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g, ' ');
}

export function clip(s: string, max: number): string {
  return s.length <= max ? s : `${s.slice(0, max)}…[+${s.length - max}]`;
}

/** Make links unclickable: alert text contains attacker-controlled content. */
export function defang(s: string): string {
  return s.replace(/\b(h)tt(ps?):\/\//gi, '$1xx$2://').replace(/\bftp:\/\//gi, 'fxp://');
}

export function errorText(e: unknown): string {
  if (!(e instanceof Error)) return String(e);
  const cause = e.cause instanceof Error ? ` (${e.cause.message})` : '';
  return e.message + cause;
}

export function readText(path: string): string | undefined {
  try {
    return readFileSync(path, 'utf8');
  } catch {
    return undefined;
  }
}

/** JOURNAL_STREAM names the journal's device and inode. It is inherited, so check that our stderr really is that stream. */
const toJournal = ((): boolean => {
  try {
    const st = fstatSync(2);
    return process.env['JOURNAL_STREAM'] === `${st.dev}:${st.ino}`;
  } catch {
    return false;
  }
})();

export function log(level: 'info' | 'warn' | 'error', message: string): void {
  // In the journal, the <n> prefix sets the priority.
  const prefix = toJournal ? { info: '<6>', warn: '<4>', error: '<3>' }[level] : `[${level}] `;
  process.stderr.write(`${prefix}${cleanText(message)}\n`);
}
