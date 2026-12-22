import { randomBytes } from 'node:crypto';
import { inspect, type InspectOptions } from '../agents/runner.ts';
import type { Config } from '../config.ts';
import { formatTime, safeLine, strings, type Message } from '../format.ts';
import type { Store } from '../store.ts';
import { rank, type Alert, type Analysis, type Fields, type Severity } from '../types.ts';
import { errorText, log } from '../util.ts';
import type { InspectionFinding, InspectionResult } from './prompt.ts';
import { look, remember, type Item, type Look, type Snapshot } from './snapshot.ts';
import { DAY, INSPECTION_RULE, type SectionName } from './sources.ts';

/** Kept for the page and the digest. */
export interface InspectionRecord {
  ts: number;
  ms: number;
  manual: boolean;
  /** Why it did not finish; null when it did. */
  error: string | null;
  summary: string;
  findings: Array<{ alertId: string; title: string; severity: Severity; repeat: boolean }>;
  /** Entries looked at, by section. */
  checked: Partial<Record<SectionName, number>>;
  gaps: string[];
  costUsd: number | null;
}

const KEEP = 30;
const RETRY_MS = 30 * 60_000;
const ATTEMPTS = 3;
/** The same evidence is reported again only after this long, or when it is judged more severe. */
const REPEAT_MS = 7 * DAY;
/** Collectors settle first; the Agent may also still be waiting for its first sign-in. */
const START_MS = 60_000;

const KV = { records: 'inspections', day: 'inspection.day', running: 'inspection.running', request: 'inspection.request', reported: 'inspection.reported' };

const dayOf = (ts: number): string => {
  const d = new Date(ts);
  return `${d.getFullYear()}-${d.getMonth() + 1}-${d.getDate()}`;
};

export const records = (store: Store): InspectionRecord[] => JSON.parse(store.getKv(KV.records) ?? '[]') as InspectionRecord[];
export const requestInspection = (store: Store, now = Date.now()): void => store.setKv(KV.request, String(now));

/** For the page: since when one is running, and whether one is waiting to start. */
export const progress = (store: Store): { running: number | null; requested: boolean } => ({ running: Number(store.getKv(KV.running) || 0) || null, requested: Boolean(store.getKv(KV.request)) });

/** When the next scheduled inspection starts. A time in the past means as soon as possible. */
export function nextInspection(hour: number | null, store: Store, now = Date.now()): number | null {
  if (hour === null) return null;
  const at = new Date(now);
  at.setHours(hour, 0, 0, 0);
  if (store.getKv(KV.day) === dayOf(now)) at.setDate(at.getDate() + 1);
  return at.getTime();
}

const SECTION: Record<'en' | 'zh', Record<SectionName, string>> = {
  en: { login: 'login', account: 'account', autostart: 'autostart', process: 'process', network: 'network', file: 'file', package: 'package', log: 'log', alert: 'alert' },
  zh: { login: '登录与操作', account: '账号', autostart: '自启动', process: '进程', network: '网络', file: '文件', package: '软件包', log: '日志', alert: '已有告警' },
};

/** The evidence as recorded on the host, not as the Agent retold it. */
export function evidenceFields(items: Item[], lang: Config['lang']): Fields {
  const out: Fields = {};
  const count = new Map<string, number>();
  for (const i of items) {
    const name = SECTION[lang][i.section];
    const n = (count.get(name) ?? 0) + 1;
    count.set(name, n);
    out[items.filter((x) => x.section === i.section).length > 1 ? `${name} ${n}` : name] = Object.entries(i.fields).map(([k, v]) => `${k}=${v}`).join('  ');
  }
  return out;
}

export function toAlert(f: InspectionFinding, s: Snapshot, lang: Config['lang'], now: number): { alert: Alert; analysis: Analysis; items: Item[] } {
  const items = f.evidence.map((id) => s.items.find((i) => i.id === id)!);
  const title = safeLine(f.title, 120);
  const fields = items.length ? evidenceFields(items, lang) : { [lang === 'zh' ? '说明' : 'note']: lang === 'zh' ? 'Agent 没有指明证据，请谨慎对待' : 'the Agent named no evidence, so treat this with care' };
  return {
    alert: { id: randomBytes(4).toString('hex'), ts: now, ruleId: INSPECTION_RULE, severity: f.severity, title: { en: `Inspection: ${title}`, zh: `巡检发现：${title}` }, event: { ts: now, type: 'inspection.finding', fields }, count: 1, suppressed: 0 },
    analysis: { verdict: f.verdict, confidence: f.confidence, severity: f.severity, summary: f.summary, attackChain: f.attackChain, actions: f.actions },
    items,
  };
}

export type Judge = (cfg: Config, stateDir: string, snapshot: Snapshot, o?: InspectOptions) => Promise<{ result: InspectionResult; costUsd: number | undefined }>;

export interface InspectorOptions {
  /** Sends or records one finding, by the usual severity settings. */
  report: (alert: Alert, analysis: Analysis) => void;
  notify: (m: Message) => void;
  /** Called after every attempt, with what went wrong if anything. */
  noted: (error: string | null) => void;
  /** Replaced in tests. */
  look?: (store: Store, now: number) => Promise<Look>;
  judge?: Judge;
}

/** Runs the daily inspection: gathers evidence, has the Agent judge it, and turns findings into alerts. */
export class Inspector {
  private readonly cfg: Config;
  private readonly stateDir: string;
  private readonly store: Store;
  private readonly o: InspectorOptions;
  private readonly abort = new AbortController();
  private notBefore: number;
  private attempts = 0;
  private busy = false;

  constructor(cfg: Config, stateDir: string, store: Store, o: InspectorOptions, now = Date.now()) {
    this.cfg = cfg;
    this.stateDir = stateDir;
    this.store = store;
    this.o = o;
    this.notBefore = now + START_MS;
    store.setKv(KV.running, ''); // left over if hostdog was killed
  }

  stop(): void {
    this.abort.abort();
    if (this.busy) this.store.setKv(KV.running, '');
  }

  /** Called every few seconds. Starts at most one inspection. */
  async tick(now = Date.now()): Promise<void> {
    if (this.busy || this.abort.signal.aborted) return;
    const manual = Boolean(this.store.getKv(KV.request));
    if (!manual && !this.due(now)) return;
    this.busy = true;
    try {
      this.store.setKv(KV.request, '');
      this.store.setKv(KV.running, String(now));
      const record = await this.run(manual, now);
      if (!record) return; // stopped meanwhile: the next start tries again
      this.store.setKv(KV.records, JSON.stringify([record, ...records(this.store)].slice(0, KEEP)));
      if (!manual) this.schedule(record, now);
      // One started by hand after today's hour takes the place of the scheduled one.
      else if (record.error === null && (nextInspection(this.cfg.inspection.hour, this.store, now) ?? Infinity) <= now) this.store.setKv(KV.day, dayOf(now));
      this.store.setKv(KV.running, '');
    } finally {
      this.busy = false;
    }
  }

  private due(now: number): boolean {
    const next = nextInspection(this.cfg.agent.backend === 'none' ? null : this.cfg.inspection.hour, this.store, now);
    return next !== null && now >= next && now >= this.notBefore;
  }

  private schedule(r: InspectionRecord, now: number): void {
    if (r.error !== null && ++this.attempts < ATTEMPTS) {
      this.notBefore = now + RETRY_MS;
      return;
    }
    this.attempts = 0;
    this.store.setKv(KV.day, dayOf(now));
    // Silence would look like a clean result.
    if (r.error !== null) this.o.notify(failedMessage(this.cfg, r));
  }

  private async run(manual: boolean, now: number): Promise<InspectionRecord | undefined> {
    const started = Date.now();
    const record: InspectionRecord = { ts: now, ms: 0, manual, error: null, summary: '', findings: [], checked: {}, gaps: [], costUsd: null };
    try {
      if (this.cfg.agent.backend === 'none') throw new Error('no Agent is configured');
      log('info', 'inspection started');
      const { snapshot, keys } = await (this.o.look ?? look)(this.store, now);
      record.gaps = snapshot.gaps;
      for (const i of snapshot.items) record.checked[i.section] = (record.checked[i.section] ?? 0) + 1;
      const { result, costUsd } = await (this.o.judge ?? inspect)(this.cfg, this.stateDir, snapshot, { signal: this.abort.signal });
      if (this.abort.signal.aborted) return undefined;
      record.summary = result.summary;
      record.costUsd = costUsd ?? null;
      record.findings = result.findings.map((f) => this.report(f, snapshot, now));
      remember(this.store, keys, now);
    } catch (e) {
      if (this.abort.signal.aborted) return undefined;
      record.error = errorText(e);
    }
    record.ms = Date.now() - started;
    this.o.noted(record.error);
    log(record.error === null ? 'info' : 'warn', record.error === null ? `inspection finished: ${record.findings.length} findings` : `inspection failed: ${record.error}`);
    return record;
  }

  private report(f: InspectionFinding, s: Snapshot, now: number): InspectionRecord['findings'][number] {
    const { alert, analysis, items } = toAlert(f, s, this.cfg.lang, now);
    const all = JSON.parse(this.store.getKv(KV.reported) ?? '{}') as Record<string, [ts: number, rank: number, alertId: string]>;
    const recent = Object.fromEntries(Object.entries(all).filter(([, [ts]]) => now - ts < REPEAT_MS));
    const old = items.map((i) => recent[i.key]);
    if (old.length > 0 && old.every((x) => x !== undefined && x[1] >= rank(f.severity)))
      return { alertId: old[0]![2], title: alert.title[this.cfg.lang], severity: f.severity, repeat: true };
    for (const i of items) recent[i.key] = [now, rank(f.severity), alert.id];
    this.o.report(alert, analysis);
    this.store.setKv(KV.reported, JSON.stringify(recent));
    return { alertId: alert.id, title: alert.title[this.cfg.lang], severity: f.severity, repeat: false };
  }
}

function failedMessage(cfg: Config, r: InspectionRecord): Message {
  const t = strings(cfg.lang);
  return {
    severity: 'medium',
    title: `⚠️ ${t.inspectionFailedTitle}`,
    text: [`${t.host}: ${cfg.host}`, `${t.time}: ${formatTime(r.ts)}`, `${t.reason}: ${safeLine(r.error ?? '', 300)}`, t.inspectionFailedText].join('\n'),
    data: { kind: 'inspection-failed', error: r.error },
  };
}

/** One line for the daily digest. */
export function digestLine(cfg: Config, store: Store, now: number): string | undefined {
  if (cfg.agent.backend === 'none' || cfg.inspection.hour === null) return undefined;
  const t = strings(cfg.lang);
  const r = records(store).find((x) => now - x.ts < DAY);
  if (!r) return `${t.inspection}: ${t.inspectionNone}`;
  if (r.error !== null) return `${t.inspection}: ${t.inspectionFailedTitle} (${safeLine(r.error, 200)})`;
  return `${t.inspection}: ${t.inspectionFound(r.findings.length)} ${safeLine(r.summary, 400)}`;
}
