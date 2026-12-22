import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { Login, LoginError, readAccount, signOut } from '../agents/account.ts';
import { analyse } from '../agents/runner.ts';
import { BUILTIN_RULES, checkChannel, defaultConfig, PACKAGE_ROOT, readConfig, statePath } from '../config.ts';
import { readStatus, running, sampleAlert } from '../diagnose.ts';
import { alertMessage, safeLine } from '../format.ts';
import { nextInspection, progress, records, requestInspection, type InspectionRecord } from '../inspect/inspector.ts';
import { send as sendNow } from '../notify/channels.ts';
import { loadRules } from '../rules.ts';
import { Store, type StoredAlert } from '../store.ts';
import { SEVERITIES } from '../types.ts';
import { latestRelease, newer, placeOf, type Place } from '../update.ts';
import { cleanText, errorText, log } from '../util.ts';
import { Access } from './access.ts';
import { RESUME, type SaveResult, type UpdateResult } from './broker.ts';
import { allowedProgram, configView, draftAgent, findAgents, mergeChannel, revisionOf } from './edit.ts';
import { digest, same, type PasswordHash } from './page.ts';
import { publicAddress, type PublicAddress } from './proxy.ts';

const MAX_BODY = 256 * 1024;
const HOUR = 3600_000;
/** The longest a connection test may take: gateways in front of code-server often give up after a minute. */
const TEST_SEC = 50;

/** The only files served; nothing is looked up from the request path. */
const JS = 'text/javascript; charset=utf-8';
const PAGES: Record<string, [file: string, type: string]> = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/theme.js': ['theme.js', JS],
  '/app.js': ['app.js', JS],
  '/dom.js': ['dom.js', JS],
  '/i18n.js': ['i18n.js', JS],
  '/icons.js': ['icons.js', JS],
  '/inter.woff2': ['inter.woff2', 'font/woff2'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
};

const HEADERS = {
  'content-security-policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
  'cache-control': 'no-store',
  // Lets the page tell our answers from those of a proxy in between.
  'x-hostdog': '1',
};

/** Before the monitor has ever run. */
const nextFirst = (hour: number | null): number | null => (hour === null ? null : new Date().setHours(hour, 0, 0, 0));

class HttpError extends Error {
  readonly status: number;
  readonly details: object;
  constructor(status: number, message: string, details: object = {}) {
    super(message);
    this.status = status;
    this.details = details;
  }
}

/** The name part of a Host header. Any port is fine, because an SSH tunnel may use another one. */
const isLocalHost = (host: string | undefined): boolean => /^(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?$/i.test(host ?? '');

/** How the Agent's last run went, as the daemon noted it. */
function agentRun(raw: string | undefined): { ts: number; error: string | null } | null {
  const r = JSON.parse(raw ?? 'null') as { ts: number; error: string | null } | null;
  return r && { ts: r.ts, error: r.error === null ? null : safeLine(r.error, 400) };
}

const inspectionView = (r: InspectionRecord) => ({
  ...r,
  error: r.error === null ? null : safeLine(r.error, 400),
  summary: cleanText(r.summary),
  gaps: r.gaps.map((g) => safeLine(g, 300)),
});

function alertView({ alert: a, status, analysis }: StoredAlert) {
  return {
    id: a.id,
    ts: a.ts,
    ruleId: a.ruleId,
    severity: a.severity,
    status,
    title: a.title,
    advice: a.advice ?? null,
    mitre: a.mitre ?? null,
    count: a.count,
    matched: a.matched === undefined ? null : safeLine(a.matched),
    also: a.also ?? [],
    fields: Object.entries(a.event.fields).map(([k, v]) => [k, safeLine(v, 4000)]),
    analysis: analysis
      ? {
          verdict: analysis.verdict,
          confidence: analysis.confidence,
          summary: cleanText(analysis.summary),
          attackChain: cleanText(analysis.attackChain),
          actions: analysis.actions.map((x) => safeLine(x, 1000)),
        }
      : null,
  };
}

export interface UiOptions {
  configPath: string;
  port: number;
  /** True when saving restarts the installed service. */
  service: boolean;
  save: (edit: unknown) => Promise<SaveResult>;
  /** Forwarding address with {{port}}, when the page is opened through code-server. */
  proxyUrl?: string | undefined;
  idleMs?: number;
  /** Installs the newest version. The page stays open while the program behind it is replaced. */
  update: (page: { session: string; port: number }) => Promise<UpdateResult>;
  /** Session of a page that is open already. No link is needed then. */
  resume?: string | undefined;
  /** Makes the page stay open and ask for a password: its settings file, and what stores a new password in it. */
  page?: { file: string; save: (password: PasswordHash) => Promise<{ ok: boolean; error?: string }> } | undefined;
  /** Replaced in tests. */
  send?: typeof sendNow;
  analyse?: typeof analyse;
  newest?: () => Promise<string>;
  place?: Place;
}

export interface Ui {
  port: number;
  /** Where to open the page. */
  url: string;
  /** Works once. */
  token: string;
  closed: Promise<'idle' | 'stopped'>;
  close(): void;
}

export async function startUi(o: UiOptions): Promise<Ui> {
  const token = randomBytes(32).toString('base64url');
  const session = o.resume ?? randomBytes(32).toString('base64url');
  const idleMs = o.idleMs ?? 15 * 60_000;
  const version = (JSON.parse(readFileSync(join(PACKAGE_ROOT, 'package.json'), 'utf8')) as { version: string }).version;
  const login = new Login();
  const programs = () => findAgents(o.service ? 0 : process.getuid!());
  const place = o.place ?? placeOf();
  const update = { latest: null as string | null, checked: 0, checking: false, checkError: null as string | null, running: false, error: null as string | null };
  let tokenUsed = o.resume !== undefined;
  let testing = false;
  let timer: NodeJS.Timeout | undefined;
  let proxy: PublicAddress | undefined;
  let finish: (why: 'idle' | 'stopped') => void = () => {};
  const closed = new Promise<'idle' | 'stopped'>((r) => (finish = r));

  const withStore = <T>(fn: (s: Store) => T, none: T): T => {
    if (!existsSync(join(statePath(), 'hostdog.db'))) return none;
    const store = new Store(statePath(), true);
    try {
      return fn(store);
    } finally {
      store.close();
    }
  };

  const access = o.page && new Access({
    file: o.page.file,
    write: o.page.save,
    load: () => withStore((s) => s.getKv('ui.sessions'), undefined),
    save: (sessions) => {
      const store = new Store(statePath());
      try {
        store.setKv('ui.sessions', sessions);
      } finally {
        store.close();
      }
    },
  });

  const findUpdate = async (): Promise<void> => {
    if (update.checking) return;
    Object.assign(update, { checking: true, checked: Date.now() });
    try {
      Object.assign(update, { latest: await (o.newest ?? (async () => (await latestRelease()).version))(), checkError: null });
    } catch (e) {
      update.checkError = safeLine(errorText(e), 300);
    } finally {
      update.checking = false;
    }
  };

  const startUpdate = (): object => {
    if (update.running) return { ok: true };
    if (!place.can) return { ok: false, code: 'by-hand' };
    // Restarting now would throw away what it has done so far.
    if (withStore((s) => running(readStatus()) && Boolean(progress(s).running), false)) return { ok: false, code: 'inspecting' };
    Object.assign(update, { running: true, error: null });
    void o.update({ session, port: (server.address() as AddressInfo).port }).then((r) => {
      // After a success this process is about to be replaced, so it stays "running".
      if (!r.ok) Object.assign(update, { running: false, error: cleanText(r.error ?? 'unknown error') });
    });
    return { ok: true };
  };

  const state = () => {
    const revision = revisionOf(o.configPath);
    const cfg = config();
    if (cfg.updateCheck && Date.now() - update.checked > 6 * HOUR) void findUpdate();
    const status = readStatus();
    // Whole clock hours, so that the counts, the comparison and the chart all cover the same time.
    const from = Math.floor(Date.now() / HOUR) * HOUR - 23 * HOUR;
    const recent = withStore((s) => s.alertsSince(from - 24 * HOUR), []);
    const count = (list: StoredAlert[]) => Object.fromEntries(SEVERITIES.map((s) => [s, list.filter((a) => a.alert.severity === s).length]));
    const today = recent.filter((a) => a.alert.ts >= from);
    const off = new Set(cfg.rules.disable);
    return {
      version,
      host: cfg.host,
      service: o.service,
      access: access ? 'password' : 'link',
      update: { latest: update.latest, available: update.latest !== null && newer(update.latest, version), checking: update.checking, checkError: update.checkError, running: update.running, error: update.error, ...place },
      revision,
      config: configView(cfg),
      agents: programs(),
      rules: loadRules(BUILTIN_RULES, cfg.rules.dir, []).map((r) => ({
        id: r.id, title: r.title, advice: r.advice ?? null, severity: r.severity, event: r.event[0], mitre: r.mitre ?? null, enabled: !off.has(r.id),
      })),
      status: {
        running: running(status),
        lastSeen: status?.stopped ?? status?.beat ?? null,
        collectors: status?.collectors ?? [],
        waiting: status?.outbox ?? 0,
      },
      last24h: count(today),
      before24h: count(recent.filter((a) => a.alert.ts < from)),
      hours: Array.from({ length: 24 }, (_, i) => {
        const ts = from + i * HOUR;
        return { ts, ...count(today.filter((a) => a.alert.ts >= ts && a.alert.ts < ts + HOUR)) };
      }),
      agentRun: withStore((s) => agentRun(s.getKv('agent')), null),
      inspection: {
        // Left over from a monitor that was killed, unless one is running.
        ...withStore((s) => (running(status) ? progress(s) : null), null) ?? { running: null, requested: false },
        next: cfg.agent.backend === 'none' ? null : withStore((s) => nextInspection(cfg.inspection.hour, s), nextFirst(cfg.inspection.hour)),
        history: withStore(records, []).map(inspectionView),
        timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
      },
      analysed: today.filter((a) => a.analysis).length,
      // Changes whenever the list of alerts does, so the page only loads the list when it has to.
      alertsTag: digest(JSON.stringify(recent.map((a) => [a.alert.id, a.status, Boolean(a.analysis)]))).slice(0, 16),
    };
  };

  const config = () => readConfig(o.configPath) ?? defaultConfig();

  const testAgent = async (raw: unknown): Promise<object> => {
    if (testing) return { ok: false, error: 'a test is already running' };
    testing = true;
    const started = Date.now();
    try {
      const cfg = config();
      const agent = draftAgent(cfg, raw, programs());
      if (agent.backend === 'none') throw new Error('no Agent is chosen');
      const { analysis, costUsd } = await (o.analyse ?? analyse)({ ...agent, timeoutSec: Math.min(agent.timeoutSec, TEST_SEC) }, cfg.lang, statePath(), sampleAlert(), []);
      return { ok: true, summary: cleanText(analysis.summary), costUsd: costUsd ?? null, ms: Date.now() - started };
    } catch (e) {
      return { ok: false, error: cleanText(errorText(e)) };
    } finally {
      testing = false;
    }
  };

  /** Everything about the Claude account. The page names a program, which must be one it could also choose. */
  const account = async (action: string, body: unknown): Promise<object> => {
    const b = (body ?? {}) as { path?: unknown; method?: unknown; code?: unknown };
    try {
      if (action === 'cancel') {
        login.cancel();
        return { ok: true };
      }
      const path = typeof b.path === 'string' ? b.path : '';
      if (!allowedProgram(config(), programs(), 'claude', path)) throw new Error('choose one of the programs found on this server');
      if (action === 'login') return { ok: true, url: await login.start(path, b.method === 'console' ? 'console' : 'claudeai', statePath()) };
      if (action === 'code') await login.submit(typeof b.code === 'string' ? b.code : '');
      if (action === 'logout') await signOut(path, statePath());
      return { ok: true, account: await readAccount(path, statePath()) };
    } catch (e) {
      return { ok: false, error: cleanText(errorText(e)), retry: e instanceof LoginError && e.retry };
    }
  };

  /** Only leaves a note: the monitor has the rights to look, this process does not. */
  const inspectNow = (): object => {
    if (config().agent.backend === 'none') return { ok: false, code: 'no-agent' };
    if (!running(readStatus())) return { ok: false, code: 'not-running' };
    const store = new Store(statePath());
    try {
      if (!progress(store).running) requestInspection(store);
    } finally {
      store.close();
    }
    return { ok: true };
  };

  const testChannel = async (raw: unknown): Promise<object> => {
    const cfg = config();
    try {
      const c: unknown = mergeChannel(raw, cfg.channels, 'channel');
      checkChannel(c, 'channel');
      await (o.send ?? sendNow)(c, alertMessage(sampleAlert(), cfg.host, cfg.lang));
      return { ok: true };
    } catch (e) {
      return { ok: false, error: errorText(e) };
    }
  };

  const touch = (): void => {
    if (access) return;
    clearTimeout(timer);
    timer = setTimeout(() => stop('idle'), idleMs);
  };

  const readBody = async (req: IncomingMessage): Promise<unknown> => {
    if (!/^application\/json\b/.test(req.headers['content-type'] ?? '')) throw new HttpError(415, 'JSON expected');
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const c of req) {
      size += (c as Buffer).length;
      if (size > MAX_BODY) throw new HttpError(413, 'too large');
      chunks.push(c as Buffer);
    }
    try {
      return JSON.parse(Buffer.concat(chunks).toString('utf8'));
    } catch {
      throw new HttpError(400, 'invalid JSON');
    }
  };

  /** For the page that stays open. Returns undefined for a signed-in request that is not about access. */
  const passwordApi = async (a: Access, req: IncomingMessage, route: string): Promise<object | undefined> => {
    const auth = req.headers['x-hostdog-session'];
    const signedIn = typeof auth === 'string' && a.valid(auth);
    if (route === 'POST /api/login' || route === 'POST /api/password') {
      const b = ((await readBody(req)) ?? {}) as { password?: unknown; setup?: unknown; current?: unknown };
      if (route === 'POST /api/login' && b.password !== undefined) return a.signIn(b.password);
      if (route === 'POST /api/password' && typeof b.setup === 'string') return a.setUp(b.setup, b.password);
      if (route === 'POST /api/password' && signedIn) return a.change(b.current, b.password);
    }
    if (!signedIn) throw new HttpError(401, 'not signed in', { signIn: a.mode() });
    if (route !== 'POST /api/logout') return undefined;
    a.signOut(auth);
    return { ok: true };
  };

  const api = async (req: IncomingMessage, route: string): Promise<unknown> => {
    const done = access && (await passwordApi(access, req, route));
    if (done) return done;
    if (!access && route === 'POST /api/login') {
      const given = (await readBody(req)) as { token?: unknown } | null;
      if (typeof given?.token !== 'string' || !same(given.token, token)) throw new HttpError(401, 'wrong token');
      if (tokenUsed) throw new HttpError(410, 'token already used');
      tokenUsed = true;
      touch();
      return { session };
    }
    // Not "Authorization", which a gateway in front may use for itself. Not a cookie either: other ports would get it.
    const auth = req.headers['x-hostdog-session'];
    if (!access && (!tokenUsed || typeof auth !== 'string' || !same(auth, session))) throw new HttpError(401, 'not signed in', { signIn: 'link' });
    // Automatic refreshes do not count as use; otherwise a forgotten tab would keep this open forever.
    if (req.headers['x-background'] !== '1') touch();
    switch (route) {
      case 'GET /api/state':
        return state();
      case 'GET /api/alerts':
        return withStore((s) => s.recentAlerts(300), []).map(alertView);
      case 'POST /api/config':
        return o.save(await readBody(req));
      case 'POST /api/inspect':
        await readBody(req);
        return inspectNow();
      case 'POST /api/update/check':
        await readBody(req);
        await findUpdate();
        return { ok: update.checkError === null };
      case 'POST /api/update':
        await readBody(req);
        return startUpdate();
      case 'POST /api/test-channel':
        return testChannel(((await readBody(req)) as { channel?: unknown } | null)?.channel);
      case 'POST /api/test-agent':
        return testAgent(((await readBody(req)) as { agent?: unknown } | null)?.agent);
      case 'POST /api/account/status':
      case 'POST /api/account/login':
      case 'POST /api/account/code':
      case 'POST /api/account/cancel':
      case 'POST /api/account/logout':
        return account(route.slice(route.lastIndexOf('/') + 1), await readBody(req));
      default:
        throw new HttpError(404, 'not found');
    }
  };

  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const reply = (status: number, type: string, body: string | Buffer): void => {
      res.writeHead(status, { ...HEADERS, 'content-type': type, ...(type === 'font/woff2' ? { 'cache-control': 'max-age=86400' } : {}) });
      res.end(req.method === 'HEAD' ? undefined : body);
    };
    try {
      // A public site could point its own name at 127.0.0.1 (DNS rebinding), so the name must be local too.
      // Behind code-server, exactly one other name is accepted.
      const host = (req.headers.host ?? '').toLowerCase();
      const viaProxy = proxy !== undefined && host === proxy.host;
      if (!viaProxy && !isLocalHost(host)) throw new HttpError(403, 'this address is not allowed; open the link that "hostdog ui" printed');
      const { origin } = req.headers;
      if (origin !== undefined && origin !== (viaProxy ? proxy!.origin : `http://${host}`)) throw new HttpError(403, 'cross-site request');
      const path = (req.url ?? '').split('?')[0]!;
      const page = Object.hasOwn(PAGES, path) ? PAGES[path] : undefined;
      if (page && (req.method === 'GET' || req.method === 'HEAD')) return reply(200, page[1], readFileSync(join(PACKAGE_ROOT, 'web', page[0])));
      reply(200, 'application/json', JSON.stringify(await api(req, `${req.method} ${path}`)));
    } catch (e) {
      const status = e instanceof HttpError ? e.status : 500;
      if (status === 500) log('error', `${req.method} ${(req.url ?? '').split('?')[0]}: ${errorText(e)}`);
      if (!res.headersSent) reply(status, 'application/json', JSON.stringify({ error: errorText(e), ...(e instanceof HttpError ? e.details : {}) }));
      req.resume();
    }
  };

  const server = createServer((req, res) => void handle(req, res));
  const stop = (why: 'idle' | 'stopped'): void => {
    clearTimeout(timer);
    login.cancel();
    server.close();
    server.closeAllConnections();
    finish(why);
  };
  await new Promise<void>((resolve, reject) => {
    server.once('error', (e: NodeJS.ErrnoException) =>
      reject(e.code === 'EADDRINUSE' ? new Error(`port ${o.port} is in use: choose another with --port`) : e),
    );
    server.listen(o.port, '127.0.0.1', resolve);
  });
  const { port } = server.address() as AddressInfo;
  try {
    if (o.proxyUrl) proxy = publicAddress(o.proxyUrl, port);
  } catch (e) {
    server.close();
    throw e;
  }
  touch();
  return { port, url: proxy?.url ?? `http://127.0.0.1:${port}/`, token, closed, close: () => stop('stopped') };
}

/** Entry point of the unprivileged process started by runUi(). */
export async function serveUi(o: { configPath: string; port: number; service: boolean; proxyUrl: string | undefined; page: string | undefined }): Promise<number> {
  if (!process.send) throw new Error('internal command: use "hostdog ui"');
  const resume = process.env[RESUME];
  delete process.env[RESUME];
  const waiting = new Map<number, (r: SaveResult & UpdateResult) => void>();
  let next = 1;
  process.on('message', (m) => {
    const { id, result } = m as { id: number; result: SaveResult & UpdateResult };
    waiting.get(id)?.(result);
    waiting.delete(id);
  });
  // The open channel to the parent would keep this process alive after an error.
  const ask = (what: object): Promise<SaveResult & UpdateResult> =>
    new Promise((resolve) => {
      const id = next++;
      waiting.set(id, resolve);
      process.send!({ id, ...what });
    });
  const page = o.page === undefined ? undefined : { file: o.page, save: (password: PasswordHash) => ask({ password }) };
  const started = startUi({ ...o, page, resume, save: (edit) => ask({ edit }), update: (open) => ask({ update: open }) });
  started.catch(() => process.disconnect?.());
  const ui = await started;
  for (const s of ['SIGINT', 'SIGTERM', 'disconnect'] as const) process.once(s, () => ui.close());
  const zh = (readConfig(o.configPath) ?? defaultConfig()).lang === 'zh';
  const user = process.env['SUDO_USER'] || process.env['USER'] || 'user';
  const link = `${ui.url}#token=${ui.token}`;
  const tunnel = `ssh -L ${ui.port}:127.0.0.1:${ui.port} ${user}@`;
  const lines = zh
    ? [
        '在浏览器中打开（链接只能用一次，请勿分享）：', `  ${link}`,
        ...(o.proxyUrl ? ['请用已登录 code-server 的浏览器打开。'] : ['服务器在远程时，先在你自己的电脑上运行：', `  ${tunnel}服务器地址`, '在 code-server 的终端里，请改用：hostdog ui --code-server']),
        '闲置 15 分钟后自动关闭，按 Ctrl+C 可立即关闭。', ...(o.service ? [`想一直开着、用密码登录：hostdog ui enable${o.proxyUrl ? ' --code-server' : ''}`] : []),
      ]
    : [
        'Open in your browser (the link works once; do not share it):', `  ${link}`,
        ...(o.proxyUrl ? ['Use the browser in which you are signed in to code-server.'] : ['If this server is remote, first run on your own computer:', `  ${tunnel}your-server`, 'In a code-server terminal, use this instead: hostdog ui --code-server']),
        'Closes after 15 idle minutes, or press Ctrl+C.', ...(o.service ? [`To keep it open and use a password: hostdog ui enable${o.proxyUrl ? ' --code-server' : ''}`] : []),
      ];
  if (page) log('info', `the page is open at ${ui.url}`);
  else if (resume) console.log(zh ? '更新完成，已打开的网页可以继续使用。按 Ctrl+C 关闭。' : 'Updated. The open page keeps working. Press Ctrl+C to close.');
  else console.log(`\n${lines.join('\n\n')}`);
  const why = await ui.closed;
  if (!page) console.log(why === 'idle' ? (zh ? '\n闲置超时，已关闭。' : '\nClosed after being idle.') : '');
  process.disconnect?.();
  return 0;
}
