import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { isSeverity } from './types.ts';
import type { FieldValue, Fields, Localized, Severity } from './types.ts';
import { log } from './util.ts';

const OPS = ['eq', 'in', 'regex', 'prefix', 'exists', 'gte', 'lte'] as const;
type Op = (typeof OPS)[number];

export type Condition =
  | { all: Condition[] }
  | { any: Condition[] }
  | { not: Condition }
  | { field: string; op: Op; value?: FieldValue | FieldValue[]; flags?: string };

export interface Rule {
  id: string;
  title: Localized;
  advice?: Localized;
  severity: Severity;
  /** Event types this rule looks at. */
  event: string[];
  when?: Condition;
  /** Fire only once `count` matching events with equal `groupBy` fields arrive within the window. */
  threshold?: { count: number; windowSec: number; groupBy: string[] };
  /** Fire only when `count` earlier events of type `event` share the `groupBy` fields. */
  after?: { event: string; count: number; windowSec: number; groupBy: string[] };
  dedupeBy?: string[];
  dedupeSec?: number;
  mitre?: string;
}

export interface CompiledRule extends Rule {
  test: (fields: Fields) => boolean;
  /** Regexes that contribute to a match, used to point at the relevant part of a long value. */
  patterns: Pattern[];
}

interface Pattern {
  field: string;
  re: RegExp;
}

const LONG = 400;

/**
 * The part of a long value that a rule matched. Pass redacted fields: cutting first and redacting
 * later could separate a secret from the word that marks it as one.
 */
export function excerpt(rule: CompiledRule, fields: Fields): string | undefined {
  for (const { field, re } of rule.patterns) {
    const v = fields[field];
    if (typeof v !== 'string' || v.length <= LONG) continue;
    const m = re.exec(v);
    if (!m) continue;
    const end = m.index + m[0].length;
    return `${field}: …${v.slice(Math.max(m.index - 60, end - 240, 0), end + 60)}…`;
  }
  return undefined;
}

export class RuleError extends Error {}

function compile(c: unknown, where: string, patterns: Pattern[]): (f: Fields) => boolean {
  if (typeof c !== 'object' || c === null) throw new RuleError(`${where}: condition must be an object`);
  const cond = c as Record<string, unknown>;
  for (const key of ['all', 'any'] as const) {
    if (key in cond) {
      if (!Array.isArray(cond[key]) || cond[key].length === 0) throw new RuleError(`${where}.${key}: must be a non-empty array`);
      const parts = cond[key].map((x, i) => compile(x, `${where}.${key}[${i}]`, patterns));
      return key === 'all' ? (f) => parts.every((p) => p(f)) : (f) => parts.some((p) => p(f));
    }
  }
  if ('not' in cond) {
    const inner = compile(cond['not'], `${where}.not`, []);
    return (f) => !inner(f);
  }
  const { field, op, value, flags } = cond as { field?: unknown; op?: unknown; value?: unknown; flags?: unknown };
  if (typeof field !== 'string') throw new RuleError(`${where}: missing "field"`);
  switch (op as Op) {
    case 'exists':
      return (f) => (f[field] !== undefined && f[field] !== '') === (value !== false);
    case 'eq':
      return (f) => f[field] === value;
    case 'in': {
      if (!Array.isArray(value)) throw new RuleError(`${where}: "in" needs an array`);
      const set = new Set(value);
      return (f) => set.has(f[field]);
    }
    case 'prefix': {
      const list = (Array.isArray(value) ? value : [value]).map(String);
      return (f) => typeof f[field] === 'string' && list.some((p) => (f[field] as string).startsWith(p));
    }
    case 'gte':
      return (f) => typeof f[field] === 'number' && f[field] >= Number(value);
    case 'lte':
      return (f) => typeof f[field] === 'number' && f[field] <= Number(value);
    case 'regex': {
      let re: RegExp;
      try {
        // "g" and "y" keep state between calls, which would make matches flaky.
        re = new RegExp(String(value), String(flags ?? '').replace(/[gy]/g, ''));
      } catch (e) {
        throw new RuleError(`${where}: ${(e as Error).message}`);
      }
      patterns.push({ field, re });
      return (f) => f[field] !== undefined && re.test(String(f[field]));
    }
    default:
      throw new RuleError(`${where}: unknown op "${String(op)}" (use ${OPS.join(', ')})`);
  }
}

function localized(v: unknown, where: string): Localized {
  if (typeof v === 'string') return { en: v, zh: v };
  const o = v as Partial<Localized> | undefined;
  const any = o?.en ?? o?.zh;
  if (typeof any !== 'string') throw new RuleError(`${where}: needs a string or {"en","zh"}`);
  return { en: o?.en ?? any, zh: o?.zh ?? any };
}

function window(v: unknown, where: string): { count: number; windowSec: number; groupBy: string[] } {
  const w = v as { count?: unknown; windowSec?: unknown; groupBy?: unknown };
  if (!Number.isInteger(w.count) || (w.count as number) < 1 || (w.count as number) > 10_000)
    throw new RuleError(`${where}.count: must be an integer from 1 to 10000`);
  if (typeof w.windowSec !== 'number' || !(w.windowSec > 0)) throw new RuleError(`${where}.windowSec: must be positive`);
  if (!Array.isArray(w.groupBy)) throw new RuleError(`${where}.groupBy: must be an array`);
  return { count: w.count as number, windowSec: w.windowSec, groupBy: w.groupBy.map(String) };
}

export function compileRule(raw: unknown, source = 'rule'): CompiledRule {
  const r = raw as Record<string, unknown>;
  if (typeof r !== 'object' || r === null || typeof r['id'] !== 'string') throw new RuleError(`${source}: rule needs an "id"`);
  const where = `${source}#${r['id']}`;
  if (!isSeverity(r['severity'])) throw new RuleError(`${where}: bad severity`);
  const event = Array.isArray(r['event']) ? r['event'].map(String) : typeof r['event'] === 'string' ? [r['event']] : [];
  if (event.length === 0) throw new RuleError(`${where}: missing "event"`);
  const patterns: Pattern[] = [];
  const rule: CompiledRule = {
    id: r['id'],
    title: localized(r['title'], `${where}.title`),
    severity: r['severity'],
    event,
    test: r['when'] === undefined ? () => true : compile(r['when'], `${where}.when`, patterns),
    patterns,
  };
  if (r['advice'] !== undefined) rule.advice = localized(r['advice'], `${where}.advice`);
  if (r['threshold'] !== undefined) rule.threshold = window(r['threshold'], `${where}.threshold`);
  if (r['after'] !== undefined) {
    const ev = (r['after'] as { event?: unknown }).event;
    if (typeof ev !== 'string') throw new RuleError(`${where}.after.event: missing`);
    rule.after = { event: ev, ...window(r['after'], `${where}.after`) };
  }
  if (Array.isArray(r['dedupeBy'])) rule.dedupeBy = r['dedupeBy'].map(String);
  if (r['dedupeSec'] !== undefined) {
    if (typeof r['dedupeSec'] !== 'number' || r['dedupeSec'] < 0) throw new RuleError(`${where}.dedupeSec: must be a number >= 0`);
    rule.dedupeSec = r['dedupeSec'];
  }
  if (typeof r['mitre'] === 'string') rule.mitre = r['mitre'];
  return rule;
}

const warned = new Set<string>();
function warnOnce(message: string): void {
  if (!warned.has(message)) log('warn', message);
  warned.add(message);
}

/** Built-in rules first, then every *.json in `extraDir`; a rule with the same id replaces the earlier one. */
export function loadRules(builtinFile: string, extraDir: string | undefined, disabled: string[]): CompiledRule[] {
  const byId = new Map<string, CompiledRule>();
  const files = [builtinFile];
  if (extraDir) {
    try {
      files.push(...readdirSync(extraDir).filter((f) => f.endsWith('.json')).sort().map((f) => join(extraDir, f)));
    } catch (e) {
      const { code } = e as NodeJS.ErrnoException;
      // Where the service is installed, only it may read its settings. Someone else can still use the built-in rules.
      if (code === 'EACCES') warnOnce(`no permission to read ${extraDir}: using the built-in rules only`);
      else if (code !== 'ENOENT') throw e;
    }
  }
  for (const file of files) {
    let list: unknown;
    try {
      list = JSON.parse(readFileSync(file, 'utf8'));
    } catch (e) {
      throw new RuleError(`${file}: ${(e as Error).message}`);
    }
    if (!Array.isArray(list)) throw new RuleError(`${file}: must contain an array of rules`);
    for (const raw of list) {
      const rule = compileRule(raw, file);
      byId.set(rule.id, rule);
    }
  }
  for (const id of disabled) byId.delete(id);
  return [...byId.values()];
}
