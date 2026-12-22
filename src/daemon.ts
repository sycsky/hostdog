import { Analyst, type Outcome } from './agents/analyst.ts';
import { analyse } from './agents/runner.ts';
import { FileCollector } from './collectors/files.ts';
import { JournalCollector } from './collectors/journal.ts';
import { NetworkCollector } from './collectors/network.ts';
import { ProcessCollector } from './collectors/process.ts';
import { BUILTIN_RULES, PACKAGE_ROOT, type Config } from './config.ts';
import { Engine } from './engine.ts';
import { digestLine, Inspector, type InspectorOptions } from './inspect/inspector.ts';
import { alertMessage, followUpMessage, formatTime, levelName, strings, type Message } from './format.ts';
import { Dispatcher, type Send } from './notify/dispatcher.ts';
import { redactEvent } from './redact.ts';
import { loadRules } from './rules.ts';
import { Store } from './store.ts';
import { rank, SEVERITIES } from './types.ts';
import type { Alert, Analysis, Collector, CollectorStatus, HostEvent, Severity } from './types.ts';
import { newer, versionAt } from './update.ts';
import { clip, errorText, log } from './util.ts';

/** Too frequent to store one by one; they are kept only when a rule matches. */
const HIGH_VOLUME = new Set(['process.start', 'net.connect', 'file.baseline', 'ssh.failed']);
const RECENT = 2000;
const RELATED = 20;
const RELATED_WINDOW_MS = 3600_000;
/** A medium alert is archived without a message only when the Agent is at least this sure it is harmless. */
const ARCHIVE_CONFIDENCE = 0.8;
const HEARTBEAT_MS = 30_000;
const SETTLE_MS = 3000;
/** How quickly "inspect now" from the page or the command line is picked up. */
const INSPECT_POLL_MS = 2000;

const maxSeverity = (a: Severity, b: Severity): Severity => (rank(a) >= rank(b) ? a : b);

export interface DaemonOptions {
  /** Replaced in tests. */
  send?: Send;
  analyse?: typeof analyse;
  look?: InspectorOptions['look'];
  judge?: InspectorOptions['judge'];
  /** Asks for the newest version, for the digest. Without it, nothing is asked. */
  newest?: () => Promise<string>;
}

export class Daemon {
  readonly store: Store;
  readonly dispatcher: Dispatcher;
  private readonly cfg: Config;
  private readonly engine: Engine;
  private readonly analyst: Analyst | undefined;
  readonly inspector: Inspector;
  private readonly collectors: Collector[] = [];
  private recent: HostEvent[] = [];
  private heartbeat: NodeJS.Timeout | undefined;
  private settled: NodeJS.Timeout | undefined;
  private inspecting: NodeJS.Timeout | undefined;
  private stopping = false;
  private readonly newest: DaemonOptions['newest'];
  private asked = 0;
  private available = '';

  constructor(cfg: Config, stateDir: string, store: Store, opts: DaemonOptions = {}) {
    this.cfg = cfg;
    this.store = store;
    this.newest = cfg.updateCheck ? opts.newest : undefined;
    const rules = loadRules(BUILTIN_RULES, cfg.rules.dir, cfg.rules.disable);
    this.engine = new Engine(rules, store.dedupe);
    this.dispatcher = new Dispatcher(cfg.channels, store, (n, min) => this.limited(n, min), opts.send);
    if (cfg.agent.backend !== 'none') {
      const run = opts.analyse ?? analyse;
      this.analyst = new Analyst((a) => run(cfg.agent, cfg.lang, stateDir, a, this.related(a)), cfg.agent.maxPerHour);
    }
    this.inspector = new Inspector(cfg, stateDir, store, {
      report: (alert, analysis) => this.reportFinding(alert, analysis),
      notify: (m) => void this.dispatcher.notify(m),
      noted: (error) => this.noteAgent(error),
      ...(opts.look ? { look: opts.look } : {}),
      ...(opts.judge ? { judge: opts.judge } : {}),
    });
    const c = cfg.collectors;
    if (c.journal.enabled) this.collectors.push(new JournalCollector(store.cursor));
    if (c.process.enabled) this.collectors.push(new ProcessCollector(c.process.intervalSec));
    if (c.network.enabled) this.collectors.push(new NetworkCollector(c.network.intervalSec, store.ports));
    if (c.files.enabled) this.collectors.push(new FileCollector(c.files.intervalSec, c.files.paths, store.files));
    log('info', `${rules.length} rules, ${this.collectors.length} collectors, agent: ${cfg.agent.backend}, channels: ${cfg.channels.length}`);
  }

  start(): void {
    // Alerts that were waiting for the Agent when we last stopped.
    for (const { alert } of this.store.pendingAlerts()) this.deliver(alert, { analysisError: 'hostdog restarted' });
    this.dispatcher.start();
    for (const c of this.collectors) c.start((ev) => this.safeHandle(ev));
    this.beat();
    this.heartbeat = setInterval(() => this.beat(), HEARTBEAT_MS);
    this.inspecting = setInterval(() => void this.inspector.tick().catch((e) => log('error', `inspection: ${errorText(e)}`)), INSPECT_POLL_MS);
    // By now every collector knows whether it has the access it needs.
    this.settled = setTimeout(() => {
      this.beat();
      for (const s of this.coverage()) if (s.state !== 'ok') log('warn', `${s.name}: ${s.state} - ${s.detail}`);
    }, SETTLE_MS);
  }

  async stop(): Promise<void> {
    this.stopping = true;
    clearInterval(this.heartbeat);
    clearTimeout(this.settled);
    clearInterval(this.inspecting);
    this.inspector.stop();
    for (const c of this.collectors) c.stop();
    this.analyst?.stop();
    await new Promise((r) => setImmediate(r)); // let the resolved analyses queue their messages
    this.dispatcher.stop();
    await Promise.race([this.dispatcher.tick(), new Promise((r) => setTimeout(r, 5000).unref())]);
    this.store.setKv('status', JSON.stringify({ stopped: Date.now() }));
  }

  coverage(): CollectorStatus[] {
    return this.collectors.map((c) => c.status());
  }

  private safeHandle(ev: HostEvent): void {
    try {
      this.handle(ev);
    } catch (e) {
      log('error', `could not process ${ev.type}: ${errorText(e)}`);
    }
  }

  handle(ev: HostEvent): void {
    if (ev.type === 'ssh.accepted') ev.fields['newSource'] = this.store.learn(`ssh/${ev.fields['user']}/${ev.fields['ip']}`, ev.ts);
    // Rules see the raw event. Everything stored, sent or shown to the Agent is the redacted copy.
    const alerts = this.engine.process(ev);
    const redacted = redactEvent(ev);
    const safe: HostEvent = { ...redacted, fields: { ...redacted.fields } };
    for (const [k, v] of Object.entries(safe.fields)) if (typeof v === 'string') safe.fields[k] = clip(v, 4000);
    if (ev.type !== 'file.baseline') {
      this.recent.push(safe);
      if (this.recent.length > RECENT * 1.5) this.recent = this.recent.slice(-RECENT);
    }
    if (alerts.length > 0 || !HIGH_VOLUME.has(ev.type)) this.store.addEvent(safe);
    // One event, one message: the most severe rule speaks and names the others.
    const [top, ...others] = alerts.sort((a, b) => rank(b.severity) - rank(a.severity)).map((a) => ({ ...this.engine.explain(a, redacted), event: safe }));
    if (!top) return;
    for (const other of others) this.store.addAlert(other, 'recorded');
    this.dispatch(others.length ? { ...top, also: others.map((o) => o.ruleId) } : top);
  }

  /** Recent events that share a process, user, address or file with the alert. */
  private related(alert: Alert): HostEvent[] {
    const f = alert.event.fields;
    const linked = (e: HostEvent): boolean => {
      const g = e.fields;
      return (
        (f['pid'] !== undefined && (g['pid'] === f['pid'] || g['ppid'] === f['pid'] || g['pid'] === f['ppid'])) ||
        (f['ip'] !== undefined && g['ip'] === f['ip']) ||
        (f['user'] !== undefined && g['user'] === f['user']) ||
        (f['path'] !== undefined && g['path'] === f['path']) ||
        // Logins, sudo and account changes give context to almost anything.
        /^(ssh\.accepted|sudo\.|user\.|file\.)/.test(e.type)
      );
    };
    return this.recent
      .filter((e) => e !== alert.event && Math.abs(alert.ts - e.ts) < RELATED_WINDOW_MS && linked(e))
      .slice(-RELATED);
  }

  private dispatch(alert: Alert): void {
    const { cfg } = this;
    if (rank(alert.severity) < rank(cfg.minNotify)) {
      this.store.addAlert(alert, 'recorded');
      return;
    }
    log('warn', `alert ${alert.id} ${alert.severity} ${alert.ruleId}`);

    if (rank(alert.severity) >= rank('high')) {
      // Never wait for the Agent, and never let it hold this back.
      this.store.addAlert(alert, 'notified');
      this.deliver(alert);
      if (!this.analyst) return;
      void this.ask(alert).then((o) => {
        if (!o.ok) {
          log('warn', `alert ${alert.id}: no Agent analysis: ${o.error}`);
          return;
        }
        this.record(alert, o.result.analysis, o.result.costUsd);
        this.dispatcher.notify(followUpMessage(alert, o.result.analysis, cfg.host, cfg.lang));
      });
      return;
    }

    if (!this.analyst) {
      this.store.addAlert(alert, 'notified');
      this.deliver(alert);
      return;
    }
    this.store.addAlert(alert, 'pending');
    void this.ask(alert).then((o) => {
      if (!o.ok) return this.deliver(alert, { analysisError: o.error });
      const { analysis, costUsd } = o.result;
      this.record(alert, analysis, costUsd);
      if (analysis.verdict === 'benign' && analysis.confidence >= ARCHIVE_CONFIDENCE) {
        this.store.setAlertStatus(alert.id, 'archived'); // listed in the daily digest
        return;
      }
      // The Agent may raise the severity but not lower it.
      this.deliver(alert, { analysis, severity: maxSeverity(alert.severity, analysis.severity) });
    });
  }

  private async ask(alert: Alert): Promise<Outcome> {
    const o = await this.analyst!.submit(alert);
    this.noteAgent(o.ok ? null : o.error);
    return o;
  }

  /** For the web page: a login that has expired would otherwise only show up in the log. */
  private noteAgent(error: string | null): void {
    if (!this.stopping) this.store.setKv('agent', JSON.stringify({ ts: Date.now(), error }));
  }

  /** What the daily inspection found. The Agent has already explained it, so it is not asked again. */
  private reportFinding(alert: Alert, analysis: Analysis): void {
    const send = rank(alert.severity) >= rank(this.cfg.minNotify);
    this.store.addAlert(alert, send ? 'notified' : 'recorded');
    this.store.setAnalysis(alert.id, analysis);
    log('warn', `alert ${alert.id} ${alert.severity} ${alert.ruleId}`);
    if (send) this.deliver(alert, { analysis });
  }

  private record(alert: Alert, analysis: Analysis, costUsd: number | undefined): void {
    this.store.setAnalysis(alert.id, analysis);
    log('info', `alert ${alert.id}: Agent says ${analysis.verdict} (${analysis.confidence})${costUsd === undefined ? '' : `, $${costUsd.toFixed(4)}`}`);
  }

  private deliver(alert: Alert, extra: Parameters<typeof alertMessage>[3] = {}): void {
    const sent = this.dispatcher.notify(alertMessage(alert, this.cfg.host, this.cfg.lang, extra));
    this.store.setAlertStatus(alert.id, sent ? 'notified' : 'rate-limited');
  }

  private limited(n: number, minutes: number): Message {
    const t = strings(this.cfg.lang);
    return { severity: 'high', title: `⚠️ ${t.limitedTitle}`, text: `${t.host}: ${this.cfg.host}\n${t.limited(n, minutes)}` };
  }

  digest(now = Date.now()): Message {
    const { lang, host } = this.cfg;
    const t = strings(lang);
    const alerts = this.store.alertsSince(now - 24 * 3600_000);
    const lines = [`${t.host}: ${host}`, `${t.time}: ${formatTime(now)}`];
    if (alerts.length === 0) lines.push(t.digestNone);
    else {
      lines.push(`${t.digest(alerts.length)}: ${SEVERITIES.toReversed()
        .map((s) => [s, alerts.filter((a) => a.alert.severity === s).length] as const)
        .filter(([, n]) => n > 0)
        .map(([s, n]) => `${levelName(s, lang)} ${n}`)
        .join(', ')}`);
      const byTitle = new Map<string, number>();
      for (const { alert } of alerts) byTitle.set(alert.title[lang], (byTitle.get(alert.title[lang]) ?? 0) + 1);
      lines.push(...[...byTitle].sort((a, b) => b[1] - a[1]).slice(0, 10).map(([title, n]) => `  ${n} × ${title}`));
    }
    // What the Agent silenced is always shown, so a fooled Agent cannot hide it for good.
    const archived = alerts.filter((a) => a.status === 'archived');
    if (archived.length) lines.push(`${t.archived}:`, ...archived.slice(0, 20).map((a) => `  ${a.alert.id} ${a.alert.title[lang]}`));
    const inspection = digestLine(this.cfg, this.store, now);
    if (inspection) lines.push(inspection);
    const current = versionAt(PACKAGE_ROOT) ?? '';
    if (this.available && newer(this.available, current)) lines.push(t.update(current, this.available));
    const gaps = this.coverage().filter((s) => s.state !== 'ok');
    lines.push(`${t.coverage}: ${gaps.length ? gaps.map((s) => `${s.name} ${s.state} (${s.detail})`).join('; ') : 'OK'}`);
    return { severity: 'info', title: `📋 ${t.digestTitle}`, text: lines.join('\n') };
  }

  private beat(now = Date.now()): void {
    if (this.stopping) return;
    try {
      this.store.setKv('status', JSON.stringify({ beat: now, pid: process.pid, collectors: this.coverage(), outbox: this.store.outboxSize() }));
      if (this.newest && now - this.asked >= 24 * 3600_000) {
        this.asked = now;
        this.newest().then((v) => (this.available = v), (e: unknown) => log('info', `looking for a newer version: ${errorText(e)}`));
      }
      const d = new Date(now);
      const today = `${d.getFullYear()}-${d.getMonth() + 1}-${d.getDate()}`;
      if (this.cfg.digestHour !== null && d.getHours() === this.cfg.digestHour && this.store.getKv('digest') !== today) {
        this.store.setKv('digest', today);
        this.dispatcher.notify(this.digest(now));
        this.store.prune(now - this.cfg.retentionDays * 24 * 3600_000);
      }
      if (this.cfg.digestHour === null && this.store.getKv('pruned') !== today) {
        this.store.setKv('pruned', today);
        this.store.prune(now - this.cfg.retentionDays * 24 * 3600_000);
      }
    } catch (e) {
      log('error', `heartbeat: ${errorText(e)}`);
    }
  }
}

