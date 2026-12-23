import { button, copy, dialog, flat, h, icon, iconButton, logo, storage, toast } from './dom.js';
import { T } from './i18n.js';

const LEVELS = ['critical', 'high', 'medium', 'low'];
const SEV_ICON = { critical: 'octagon-alert', high: 'triangle-alert', medium: 'circle-alert', low: 'info', info: 'info' };
const NAV = { overview: 'layout-dashboard', alerts: 'bell', inspect: 'scan-search', channels: 'send', agent: 'bot', rules: 'sliders-horizontal' };
const COLLECTOR_ICON = { journal: 'key-round', process: 'cpu', network: 'network', files: 'file-lock-2' };
const SECTION_ICON = { login: 'key-round', account: 'user-round', autostart: 'calendar-clock', process: 'cpu', network: 'network', file: 'file-lock-2', package: 'package', log: 'scroll-text', alert: 'bell' };
const INSTALL = { claude: 'sudo npm install -g @anthropic-ai/claude-code', pi: 'sudo npm install -g @earendil-works/pi-coding-agent' };
const MODELS = ['haiku', 'sonnet', 'opus'];
/** As in src/config.ts. Empty: the default. */
const EFFORTS = { claude: ['', 'low', 'medium', 'high', 'xhigh', 'max'], pi: ['', 'off', 'minimal', 'low', 'medium', 'high', 'xhigh'] };
const KEY_NAME = /^[A-Z][A-Z0-9_]{0,60}_API_KEY$/;
const CHANGES = 'https://github.com/sycsky/hostdog/blob/main/CHANGELOG.md';
const app = document.getElementById('app');
const proxied = location.protocol === 'https:';

let lang = sessionStorage.getItem('lang') ?? (navigator.language.startsWith('zh') ? 'zh' : 'en');
// A page opened with a link is signed in for this tab only. With a password, the browser stays signed in.
// The path is part of the name, because pages behind the same code-server share their storage.
const LASTING = `hostdog-session ${location.pathname}`;
let session = sessionStorage.getItem('session') ?? storage.get(LASTING);
let data; // what the server reported
let draft; // what the form holds
let clean = ''; // draft as loaded, to tell whether something changed
let alerts = [];
let level = 'all';
let query = '';
let ruleQuery = '';
let problem = null; // shown in the save bar
let busy = false;
let agreed = false;
let showErrors = false;
let customModel = false;
let updating = false; // from the click until the new version answers
let offline = false; // the server did not answer the last time
let trial = null; // last connection test: { state, text, detail }
let account = { path: null, info: undefined }; // info: undefined = loading, null = unknown
const tests = new Map(); // channel -> { state, text }
const editing = new Set(); // channels whose fields are open

const t = () => T[lang];
const locale = () => (lang === 'zh' ? 'zh-CN' : 'en-GB');
const page = () => (NAV[location.hash.slice(1)] ? location.hash.slice(1) : 'overview');
const isDirty = () => draft !== undefined && JSON.stringify(draft) !== clean;
const formatTime = (ts) => new Date(ts).toLocaleString(locale(), { dateStyle: 'medium', timeStyle: 'medium' });

function ago(ts) {
  const s = Math.round((Date.now() - ts) / 1000);
  if (s < 45) return t().justNow;
  const [n, unit] = s < 3600 ? [s / 60, 'minute'] : s < 86_400 ? [s / 3600, 'hour'] : [s / 86_400, 'day'];
  return new Intl.RelativeTimeFormat(locale(), { numeric: 'auto' }).format(-Math.max(1, Math.round(n)), unit);
}

/* ---- talking to the server ---- */

class Closed extends Error {}
class SignedOut extends Error {} // its message says how to sign in: "link", "password" or "setup"

async function call(method, path, body, background = false) {
  let res;
  try {
    res = await fetch(path, {
      method,
      headers: { ...(session ? { 'x-hostdog-session': session } : {}), ...(background ? { 'x-background': '1' } : {}), ...(body ? { 'content-type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new Closed();
  }
  // Without this header the answer is from code-server or a gateway: hostdog has closed, or a login has expired.
  // Gateways such as Authelia redirect to their login page instead of answering 401.
  if (!res.headers.has('x-hostdog')) throw new Closed(res.status === 401 || res.redirected ? 'login' : '');
  const json = await res.json();
  if (res.status === 401 || res.status === 410) throw new SignedOut(json.signIn ?? 'link');
  if (!res.ok) throw new Error(json.error);
  return json;
}

async function guard(fn) {
  try {
    await fn();
  } catch (e) {
    if (e instanceof Closed && e.message === 'login') dead(t().proxyTitle, t().proxyText, button(t().reload, { cls: 'main', onclick: () => location.reload() }, 'refresh-cw'));
    else if (e instanceof Closed && data?.access === 'password' && draft) lost();
    else if (e instanceof Closed && storage.get(LASTING)) dead(t().lostTitle, t().lostText, button(t().retry, { cls: 'main', onclick: () => location.reload() }, 'refresh-cw'));
    else if (e instanceof Closed) dead(t().closedTitle, t().closedText);
    else if (e instanceof SignedOut) signInAgain(e.message);
    else if (data) toast('bad', t().failed + e.message);
    else app.replaceChildren(h('div', { cls: 'dead' }, logo(), h('p', { cls: 'wrap' }, t().failed + e.message), button(t().retry, { onclick: () => guard(start) }, 'refresh-cw')));
  }
}

/** Replaces the whole page. Nothing runs in the background afterwards. */
function leave(...content) {
  clearInterval(poll);
  clearTimeout(followTimer);
  draft = undefined;
  shell = undefined;
  document.title = 'hostdog';
  document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
  for (const d of document.querySelectorAll('dialog')) d.close();
  app.replaceChildren(...content);
}

const dead = (title, text, action = command(proxied ? 'hostdog ui --code-server' : 'hostdog ui')) => leave(h('div', { cls: 'dead' }, logo(), h('h1', {}, title), h('p', {}, text), action));

/** A page that stays open outlives a restart of the server or a lost connection: it keeps what it shows and tries again. */
function lost() {
  if (!offline) toast('bad', t().offline);
  offline = true;
  drawFrame();
  drawBar();
}

/* ---- signing in ---- */

function keepSession(s, lasting) {
  session = s;
  if (lasting) {
    sessionStorage.removeItem('session');
    storage.set(LASTING, s);
  } else sessionStorage.setItem('session', s);
}

function signInAgain(how) {
  const other = sessionStorage.getItem('session') === null ? null : storage.get(LASTING);
  sessionStorage.removeItem('session');
  if (other) {
    session = other; // this tab was opened with a link earlier
    return void guard(start);
  }
  session = null;
  storage.remove(LASTING);
  if (how === 'link') dead(t().linkTitle, t().linkText);
  else if (how === 'setup') dead(t().gate.noneTitle, t().gate.noneText, command('hostdog ui password'));
  else passwordPage();
}

/** What to tell someone whose password was not accepted. */
function refusal(r) {
  const x = t().gate;
  const wait = r.wait ? x.wait(r.wait < 60 ? x.seconds(r.wait) : x.minutes(Math.ceil(r.wait / 60))) : '';
  return r.code === 'wrong' ? x.wrong + wait : r.code === 'wait' ? wait : r.code === 'failed' ? t().failed + (r.error ?? '') : x[r.code];
}

const passwordInput = (id, label, autocomplete, help) => field(label, h('input', { type: 'password', name: id, autocomplete, required: true, maxlength: '200' }), { id, help });
/** Password managers file the password under this name. */
const accountName = () => h('input', { type: 'text', name: 'username', autocomplete: 'username', value: 'hostdog', readonly: true, tabindex: '-1', cls: 'sr', 'aria-hidden': 'true' });
const newPasswords = () => [passwordInput('password-new', t().gate.fresh, 'new-password', t().gate.rule), passwordInput('password-again', t().gate.again, 'new-password')];

/** A form for passwords. `send` gets the values by name and returns the server's answer. */
function passwordForm(fields, label, send, done) {
  const error = h('p', { cls: 'result bad', role: 'alert', hidden: true });
  const submit = button(label, { cls: 'main', type: 'submit' });
  const say = (text) => {
    error.replaceChildren(icon('circle-alert'), h('span', { cls: 'wrap' }, text));
    error.hidden = !text;
  };
  return h('form', {
    onsubmit: async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      const values = Object.fromEntries(new FormData(form));
      if (values['password-again'] !== undefined && values['password-again'] !== values['password-new']) return say(t().gate.differ);
      submit.disabled = true;
      say('');
      await guard(async () => {
        try {
          const r = await send(values);
          if (r.ok) return await done(r, form);
          say(refusal(r));
          form.querySelector('input:not([readonly])').select();
        } catch (x) {
          if (!(x instanceof Closed) || x.message === 'login') throw x;
          say(t().lostTitle);
        }
      });
      submit.disabled = false;
    },
  }, accountName(), fields, error, submit);
}

function gate(title, text, form) {
  leave(h('div', { cls: 'gate' }, h('span', { cls: 'mark' }, logo()), h('h1', {}, title), h('p', { cls: 'soft' }, text), form));
  form.querySelector('input:not([readonly])').focus();
}

const passwordPage = () => gate(t().gate.title, t().gate.text,
  passwordForm([passwordInput('password', t().gate.password, 'current-password')], t().gate.signIn, (v) => call('POST', 'api/login', { password: v.password }), entered));

const setupPage = (setup) => gate(t().gate.setTitle, t().gate.setText,
  passwordForm(newPasswords(), t().gate.set, (v) => call('POST', 'api/password', { setup, password: v['password-new'] }), entered));

function entered(r) {
  sessionStorage.removeItem('setup');
  keepSession(r.session, true);
  return start();
}

function openAccess() {
  const x = t().gate;
  const el = dialog('modal', x.menu);
  const form = passwordForm([passwordInput('password', x.current, 'current-password'), newPasswords()], x.change,
    (v) => call('POST', 'api/password', { current: v.password, password: v['password-new'] }),
    (r) => {
      keepSession(r.session, true);
      el.close();
      toast('ok', x.changed);
    });
  el.append(h('header', {}, h('h2', { cls: 'grow' }, x.menu), iconButton(t().close, 'x', () => el.close())),
    h('div', { cls: 'scroll' }, h('p', { cls: 'soft' }, x.about), form),
    h('footer', {}, button(x.signOut, { cls: 'ghost', id: 'leave', onclick: () => guard(async () => { await call('POST', 'api/logout', {}); throw new SignedOut('password'); }) }, 'log-out')));
  form.querySelector('input:not([readonly])').focus();
}

function loadDraft() {
  const c = data.config;
  const a = c.agent;
  draft = {
    lang: c.lang,
    minNotify: c.minNotify,
    digestHour: c.digestHour,
    inspection: { ...c.inspection },
    disabledRules: [...c.disabledRules],
    agent: { backend: a.backend, path: a.path, model: a.model, effort: a.effort, auth: a.auth, maxPerHour: a.maxPerHour, maxBudgetUsd: a.maxBudgetUsd, keyName: a.backend === 'claude' ? 'ANTHROPIC_API_KEY' : (a.keyNames[0] ?? ''), keyValue: '' },
    channels: c.channels.map((x) => ({ keep: x.keep, type: x.type, url: '', secret: '', token: '', chatId: x.chatId ?? '', dropSecret: false })),
  };
  clean = JSON.stringify(draft);
  agreed = a.backend !== 'none';
  customModel = a.backend === 'claude' && a.model !== '' && !MODELS.includes(a.model);
  showErrors = false;
  problem = null;
  trial = null;
  tests.clear();
  editing.clear();
}

async function load(background = false) {
  const before = data?.alertsTag;
  data = await call('GET', 'api/state', undefined, background);
  offline = false;
  if (data.alertsTag !== before) alerts = await call('GET', 'api/alerts', undefined, background);
}

/** Reads who is signed in to Claude Code, once per program. */
function needAccount(path, again = false) {
  if (!path || (account.path === path && !again)) return;
  account = { path, info: undefined };
  void guard(async () => {
    const r = await call('POST', 'api/account/status', { path }, true);
    if (account.path !== path) return;
    account.info = r.ok ? r.account : null;
    render();
  });
}

const savedAccountPath = () => (data.config.agent.backend === 'claude' && data.config.agent.auth === 'account' ? data.config.agent.path : '');
const signedOut = (path) => account.path === path && account.info?.signedIn === false;

/** Problems by field, such as { "channels.0.url": "..." }. The server checks everything again. */
function problems() {
  const n = t().need;
  const out = {};
  draft.channels.forEach((c, i) => {
    const old = c.keep === null ? null : data.config.channels[c.keep];
    if (c.type === 'telegram') {
      if (c.token ? !/^\d+:[\w-]+$/.test(c.token) : !old?.hasToken) out[`channels.${i}.token`] = n.token;
      if (!c.chatId.trim()) out[`channels.${i}.chatId`] = n.chatId;
    } else if (c.url ? !(c.url.startsWith('https://') || (c.type === 'webhook' && /^http:\/\/(127\.0\.0\.1|localhost)[:/]/.test(c.url))) : !old?.hasUrl) out[`channels.${i}.url`] = n.url;
  });
  if (!(draft.inspection.maxBudgetUsd >= 0.01 && draft.inspection.maxBudgetUsd <= 100)) out['inspect.maxBudgetUsd'] = n.number;
  const a = draft.agent;
  const old = data.config.agent;
  if (a.backend !== 'none') {
    if (!usable(a.backend).includes(a.path)) out['agent.path'] = n.path;
    if ((a.keyName || a.keyValue) && !KEY_NAME.test(a.keyName)) out['agent.keyName'] = n.keyName;
    // A file written by hand may use other credentials, so an unchanged choice is left alone.
    if (a.backend === 'claude' && a.auth === 'apiKey' && !a.keyValue && !old.keyNames.includes('ANTHROPIC_API_KEY') && !(old.backend === 'claude' && old.auth === 'apiKey')) out['agent.key'] = n.key;
    if (a.backend === 'claude' && a.auth === 'account' && signedOut(a.path)) out['agent.account'] = n.account;
    if (!(a.maxPerHour >= 0 && a.maxPerHour <= 1000)) out['agent.maxPerHour'] = n.number;
    if (!(a.maxBudgetUsd >= 0.01 && a.maxBudgetUsd <= 100)) out['agent.maxBudgetUsd'] = n.number;
    if (!agreed) out['agent.agree'] = n.agree;
  }
  return out;
}

function usable(backend) {
  const c = data.config.agent;
  return [...data.agents.filter((x) => x.backend === backend && !x.problem).map((x) => x.path), ...(c.backend === backend ? [c.path] : [])];
}

/* ---- building blocks ---- */

const lead = (text) => h('p', { cls: 'lead' }, text);
const card = (title, props, ...body) => h('section', { cls: `card ${props.cls ?? ''}` }, title && h('header', {}, h('h2', {}, title), props.sub && h('span', { cls: 'sub' }, props.sub), props.extra), body);
const chip = (tone, text, name) => h('span', { cls: `chip ${tone}` }, name ? icon(name) : h('i', { cls: 'dot' }), text);
const sev = (s) => h('span', { cls: `chip sev-${s}` }, icon(SEV_ICON[s]), t().sev[s]);
const errorLine = (text) => showErrors && text && h('p', { cls: 'error' }, icon('circle-alert'), text);
const empty = (name, title, text) => h('div', { cls: 'empty' }, icon(name), h('b', {}, title), h('p', {}, text));

function command(text) {
  const b = iconButton(t().copy, 'copy', () => copy(text, b));
  return h('span', { cls: 'command' }, h('code', {}, text), b);
}

function field(label, control, { help, error, id } = {}) {
  if (error && showErrors) control.setAttribute('aria-invalid', 'true');
  if (id) control.id = id;
  return h('label', { cls: 'field' }, h('span', { cls: 'label' }, label), control, help && h('small', {}, help), errorLine(error));
}

/** An input bound to one draft value. Typing updates the save bar but does not redraw the page. */
function input(obj, key, props = {}) {
  return h('input', {
    type: 'text', autocomplete: 'off', spellcheck: 'false', value: obj[key] ?? '', ...props,
    oninput: (e) => {
      obj[key] = props.type === 'number' ? e.target.valueAsNumber : e.target.value;
      drawBar();
    },
  });
}
const secretInput = (obj, key, isSet) => input(obj, key, { type: 'password', autocomplete: 'new-password', placeholder: isSet ? t().isSet : '' });

function select(value, options, onchange) {
  const el = h('select', { onchange: (e) => onchange(e.target.value) }, options.map(([v, label]) => h('option', { value: v }, label)));
  el.value = value;
  return el;
}

/** A row of mutually exclusive choices. options: [value, label, count or icon class] */
function segmented(name, label, value, options, onchange) {
  return h('div', { cls: 'segmented', role: 'radiogroup', 'aria-label': label }, options.map(([v, text, extra]) =>
    h('label', {}, h('input', { type: 'radio', name, id: `${name}-${v}`, checked: v === value, onchange: () => onchange(v) }), h('span', {}, text, extra))));
}

/** Larger choices with a line of explanation. options: [value, title, help, icon] */
function choices(name, label, value, options, onchange) {
  return h('div', { cls: 'choices', role: 'radiogroup', 'aria-label': label }, options.map(([v, title, help, pic]) =>
    h('label', { cls: 'choice' }, h('input', { type: 'radio', name, id: `${name}-${v}`, checked: v === value, onchange: () => onchange(v) }),
      pic && icon(pic), h('span', { cls: 'grow' }, h('b', {}, title), h('small', {}, help)), h('i', { cls: 'radio' }))));
}

/* ---- overview ---- */

function hero() {
  const { status: s, service } = data;
  const limited = s.collectors.filter((c) => c.state !== 'ok' && c.state !== 'disabled');
  const [tone, title, text] = !s.running
    ? ['bad', t().heroOff, s.lastSeen ? t().lastSeen(formatTime(s.lastSeen)) : t().neverRan]
    : limited.length
      ? ['warn', t().heroPartial, t().heroPartialText(limited.map((c) => t().collectors[c.name] ?? c.name).join(lang === 'zh' ? '、' : ', '))]
      : ['ok', t().heroOk, t().heroOkText];
  const [hint, cmd] = !s.running ? [t().start, service ? 'sudo systemctl start hostdog' : 'hostdog run'] : limited.length ? (service ? [t().fixService, 'hostdog doctor'] : [t().fixManual, 'hostdog setup']) : [];
  return h('section', { cls: `card hero ${tone}` },
    h('div', { cls: 'hero-top' },
      h('div', { cls: 'orb' }, logo()),
      h('div', { cls: 'grow' }, h('h2', {}, title), h('p', {}, text)),
      cmd && h('div', { cls: 'hero-fix' }, h('small', {}, hint), command(cmd))),
    s.collectors.length > 0 && h('div', { cls: 'cells' }, s.collectors.map((c) => {
      const state = s.running ? c.state : 'disabled';
      return h('div', { title: c.detail }, icon(COLLECTOR_ICON[c.name] ?? 'plug'),
        h('div', { cls: 'grow' }, h('b', {}, t().collectors[c.name] ?? c.name), h('small', {}, s.running && c.state === 'degraded' ? (t().limits[c.name] ?? c.detail) : c.state === 'down' ? c.detail : t().checks[c.name])),
        chip({ ok: 'ok', degraded: 'warn', down: 'bad', disabled: '' }[state], s.running ? t().state[c.state] : '—'));
    })));
}

function updateBanner() {
  const u = data.update;
  return u.available && h('section', { cls: 'card banner' }, icon('circle-arrow-up'), h('div', { cls: 'grow' }, h('b', {}, t().update.banner(u.latest)), h('small', {}, t().update.bannerText(data.version))),
    button(t().update.see, { cls: 'main', id: 'update-see', onclick: openUpdate }));
}

function tiles() {
  return h('div', { cls: 'tiles' }, LEVELS.map((l) => {
    const n = data.last24h[l];
    return h('a', { cls: `card tile sev-${l} ${n ? '' : 'zero'}`, href: '#alerts', onclick: () => { level = l; query = ''; } },
      h('span', { cls: 'tile-label' }, icon(SEV_ICON[l]), t().sev[l]), h('strong', {}, String(n)), h('small', {}, t().versus(n - data.before24h[l])));
  }));
}

function chart() {
  const order = [...LEVELS].reverse(); // the most severe on top
  const totals = data.hours.map((x) => LEVELS.reduce((n, l) => n + x[l], 0));
  const peak = Math.max(...totals);
  const step = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 1e4, 1e5].find((x) => x * 4 >= peak) ?? peak;
  const top = Math.max(4, Math.ceil(peak / step) * step);
  const hour = (ts) => new Date(ts).toLocaleTimeString(locale(), { hour: '2-digit', minute: '2-digit', hour12: false });
  const tip = h('div', { cls: 'tip', hidden: true });
  const show = (x, i, el) => {
    tip.hidden = false;
    tip.replaceChildren(h('b', {}, `${hour(x.ts)} – ${hour(x.ts + 3600_000)}`),
      ...LEVELS.filter((l) => x[l]).map((l) => h('span', {}, h('i', { cls: `key sev-${l}` }), t().sev[l], h('em', {}, String(x[l])))),
      h('span', { cls: 'sum' }, t().total, h('em', {}, String(totals[i]))));
    const left = el.offsetLeft + el.offsetWidth / 2;
    tip.style.left = `${Math.min(Math.max(left, 74), el.parentElement.offsetWidth - 74)}px`;
  };
  return card(t().trend, { cls: 'chart', sub: t().window, extra: h('div', { cls: 'legend' }, LEVELS.map((l) => h('span', {}, h('i', { cls: `key sev-${l}` }), t().sev[l]))) },
    h('div', { cls: 'plot', 'aria-hidden': 'true' },
      h('div', { cls: 'grid' }, [1, 0.5, 0].map((x) => h('span', {}, String(top * x)))),
      h('div', { cls: 'bars', onpointerleave: () => { tip.hidden = true; } }, data.hours.map((x, i) => {
        const col = h('div', { cls: 'col', onpointerenter: () => show(x, i, col) },
          h('div', { cls: 'stack', vars: { height: `${(totals[i] / top) * 100}%` } }, [...order].reverse().filter((l) => x[l]).map((l) => h('i', { cls: `sev-${l}`, vars: { 'flex-grow': String(x[l]) } }))),
          i % 4 === 3 && h('time', {}, hour(x.ts)));
        return col;
      }), tip),
      peak === 0 && h('p', { cls: 'quiet' }, icon('shield-check'), t().quiet)),
    h('table', { cls: 'sr' }, h('caption', {}, `${t().trend}, ${t().window}`),
      h('thead', {}, h('tr', {}, h('th', {}, t().hour), LEVELS.map((l) => h('th', {}, t().sev[l])))),
      h('tbody', {}, data.hours.filter((_, i) => totals[i]).map((x) => h('tr', {}, h('th', {}, hour(x.ts)), LEVELS.map((l) => h('td', {}, String(x[l]))))))));
}

function agentState() {
  const a = data.config.agent;
  if (a.backend === 'none') return ['todo', t().needAgent, t().needAgentText];
  if (signedOut(savedAccountPath())) return ['bad', t().nav.agent, t().agentLogin];
  if (data.agentRun?.error) return ['bad', t().nav.agent, t().agentFailed];
  return ['ok', t().nav.agent, t().agentText(t()[a.backend], data.analysed)];
}

function inspectionState() {
  const x = t().inspect;
  const [last] = data.inspection.history;
  if (data.config.agent.backend === 'none') return ['todo', x.item, x.itemOff];
  if (last?.error) return ['bad', x.item, x.failed];
  if (data.config.inspection.hour === null) return ['todo', x.item, x.itemNoTime];
  if (!last) return ['todo', x.item, x.itemNever];
  return ['ok', x.item, `${ago(last.ts)} · ${last.findings.length ? x.found(last.findings.length) : x.clean}`];
}

function checklist() {
  const { status: s, config: c, service } = data;
  const limited = s.collectors.filter((x) => x.state !== 'ok').length;
  const items = [
    s.running ? ['ok', t().monitor, t().runText] : ['bad', t().needRun, t().needRunText],
    [...(c.channels.length ? ['ok', t().nav.channels, t().channelText(c.channels.length)] : ['todo', t().needChannel, t().needChannelText]), '#channels'],
    [...agentState(), '#agent'],
    [...inspectionState(), '#inspect'],
    s.collectors.length && !limited ? ['ok', t().access, t().accessText] : ['todo', t().needAccess, limited ? t().needAccessText(limited) : service ? 'hostdog doctor' : 'hostdog setup'],
  ];
  const done = items.filter((x) => x[0] === 'ok').length;
  return card(t().setup, { cls: 'checklist', extra: h('span', { cls: 'sub' }, t().of(done, items.length)) },
    h('div', { cls: 'progress', 'aria-hidden': 'true' }, items.map((_, i) => h('i', { cls: i < done ? 'on' : '' }))),
    h('ul', {}, items.map(([state, title, text, href]) => h('li', {}, h(href ? 'a' : 'div', { href, cls: `item ${state}` },
      icon({ ok: 'circle-check', bad: 'circle-alert', todo: 'plus' }[state]), h('span', { cls: 'grow' }, h('b', {}, title), h('small', {}, text)), href && icon('chevron-right', 'go'))))));
}

/* ---- updates ---- */

let drawUpdate = () => {};

function openUpdate() {
  const x = t().update;
  let error = '';
  let checking = false;
  const el = dialog('modal', x.title, () => { drawUpdate = () => {}; });
  const check = () => guard(async () => {
    checking = true;
    error = '';
    drawUpdate();
    try {
      await call('POST', 'api/update/check', {});
      await load(true);
    } finally {
      checking = false;
      drawUpdate();
    }
    render();
  });
  const start = () => guard(async () => {
    error = '';
    updating = true;
    drawUpdate();
    try {
      const r = await call('POST', 'api/update', {});
      if (r.ok) await untilUpdated();
      else error = r.code === 'inspecting' ? x.inspecting : x.byHand;
    } finally {
      updating = false;
      if (data && draft) drawUpdate();
    }
  });
  drawUpdate = () => {
    const u = data.update;
    const problem = error || (u.error ? x.failed + u.error : '') || (u.checkError ? x.checkFailed + u.checkError : '');
    const row = (label, ...value) => h('div', {}, h('dt', {}, label), h('dd', {}, value));
    el.replaceChildren(h('header', {}, h('h2', { cls: 'grow' }, x.title), iconButton(t().close, 'x', () => el.close())),
      h('div', { cls: 'scroll' },
        h('dl', { cls: 'meta versions' }, row(x.current, h('code', {}, `v${data.version}`)),
          row(x.latest, u.latest ? [h('code', {}, `v${u.latest}`), u.available ? chip('accent', x.can) : chip('ok', x.newest)] : x.unknown,
            u.available && h('a', { cls: 'link', href: CHANGES, target: '_blank', rel: 'noopener noreferrer' }, x.notes))),
        updating ? h('p', { cls: 'result wait', role: 'status' }, icon('loader-circle'), h('span', {}, x.working))
          : [
            problem && h('p', { cls: 'result bad', role: 'alert' }, icon('circle-alert'), h('span', { cls: 'wrap' }, problem)),
            u.available && u.can && h('p', { cls: 'soft' }, `${x.how}${lang === 'zh' ? '' : ' '}${data.service ? x.pauseService : x.pauseGlobal}`),
            u.available && isDirty() && u.can && h('p', { cls: 'soft' }, x.dirty),
            u.available && (!u.can || u.error) && [h('p', { cls: 'soft' }, u.can ? x.orByHand : x.byHand), command(u.command)],
          ]),
      h('footer', {}, button(checking || u.checking ? x.checking : x.check, { cls: 'ghost', id: 'update-check', disabled: checking || u.checking || updating, onclick: check }, 'refresh-cw'),
        u.available && u.can && button(x.to(u.latest), { cls: 'main', id: 'update-start', disabled: updating || isDirty(), onclick: start }, 'circle-arrow-up')));
  };
  drawUpdate();
}

/** The server goes away for a moment and comes back as the new version, which knows this session. */
async function untilUpdated() {
  const from = data.version;
  const until = Date.now() + 5 * 60_000;
  for (;;) {
    await new Promise((r) => setTimeout(r, 1500));
    let now;
    try {
      now = await call('GET', 'api/state', undefined, true);
    } catch (e) {
      if (!(e instanceof Closed) || e.message === 'login') throw e;
      if (Date.now() > until) return dead(t().closedTitle, t().update.late);
      continue;
    }
    if (now.version !== from) {
      sessionStorage.setItem('updated', now.version);
      location.reload();
      return new Promise(() => {}); // nothing more to do on this page
    }
    data = now;
    if (!now.update.running) return undefined;
  }
}

/* ---- alerts ---- */

const GIST = ['user', 'ip', 'path', 'command', 'cmdline', 'remote', 'port', 'remoteIp', 'detail'];
const gist = (a) => (a.fields.some(([k]) => GIST.includes(k)) ? a.fields.filter(([k]) => GIST.includes(k)) : a.fields).map(([, v]) => v).join('  ');
const VERDICT_TONE = { benign: 'ok', suspicious: 'warn', malicious: 'bad' };

function filtered() {
  const q = query.trim().toLowerCase();
  return alerts.filter((a) => (level === 'all' || a.severity === level) && (!q || `${a.title.zh} ${a.title.en} ${a.ruleId} ${a.id} ${a.fields.map((f) => f[1]).join(' ')}`.toLowerCase().includes(q)));
}

const alertRows = (list) => h('ul', { cls: 'rows' }, list.map((a) => h('li', {}, h('button', { type: 'button', cls: 'alert', id: `alert-${a.id}`, onclick: () => openAlert(a.id) },
  sev(a.severity),
  h('span', { cls: 'grow' }, h('b', {}, a.title[lang]), h('code', {}, gist(a).slice(0, 300))),
  a.analysis ? chip(VERDICT_TONE[a.analysis.verdict], t().verdict[a.analysis.verdict], 'sparkles') : h('span', { cls: 'note' }, t().status[a.status]),
  h('time', { title: formatTime(a.ts) }, ago(a.ts)), icon('chevron-right', 'go')))));

/** The value with the part that triggered the rule marked. */
function evidence(v, matched) {
  const at = matched ? v.indexOf(matched) : -1;
  return at < 0 ? v : [v.slice(0, at), h('mark', {}, matched), v.slice(at + matched.length)];
}

function openAlert(id) {
  const list = filtered().some((a) => a.id === id) && page() === 'alerts' ? filtered() : alerts;
  let at = list.findIndex((a) => a.id === id);
  const el = dialog('drawer', t().nav.alerts, () => document.getElementById(`alert-${list[at].id}`)?.focus());
  const go = (step) => {
    if (!list[at + step]) return;
    at += step;
    draw();
    // The buttons were replaced, so give the keyboard its place back.
    (el.querySelector(`[data-step="${step}"]:not(:disabled)`) ?? el.querySelector(`[data-step="${-step}"]`)).focus();
  };
  const draw = () => {
    const a = list[at];
    const n = a.analysis;
    const shown = a.fields.some(([, v]) => a.matched && v.includes(a.matched));
    el.replaceChildren(
      h('header', {}, sev(a.severity), h('time', { cls: 'grow', title: formatTime(a.ts) }, ago(a.ts)),
        iconButton(t().prev, 'chevron-up', () => go(-1), { 'data-step': '-1', disabled: at === 0 }), iconButton(t().next, 'chevron-down', () => go(1), { 'data-step': '1', disabled: at === list.length - 1 }), iconButton(t().close, 'x', () => el.close())),
      h('div', { cls: 'scroll' },
        h('h2', {}, a.title[lang]),
        h('section', { cls: `analysis ${n ? VERDICT_TONE[n.verdict] : ''}` },
          h('h3', {}, icon('sparkles'), t().analysis),
          n ? [
            h('div', { cls: 'verdict' }, h('b', {}, t().verdict[n.verdict]), h('span', {}, `${t().confidence} ${Math.round(n.confidence * 100)}%`), h('div', { cls: 'meter' }, h('i', { vars: { width: `${Math.round(n.confidence * 100)}%` } }))),
            h('p', { cls: 'wrap' }, n.summary),
            n.attackChain && [h('h4', {}, t().chain), h('p', { cls: 'wrap' }, n.attackChain)],
            n.actions.length > 0 && [h('h4', {}, t().steps), h('ol', { cls: 'wrap' }, n.actions.map((x) => h('li', {}, x))), h('small', {}, t().stepsNote)],
          ] : h('p', { cls: 'soft' }, a.status === 'pending' ? t().status.pending : t().noAnalysis)),
        a.advice && h('section', {}, h('h3', {}, t().advice), h('p', { cls: 'wrap' }, a.advice[lang])),
        h('section', {}, h('h3', {}, t().evidence), h('dl', { cls: 'fields' },
          a.fields.map(([k, v]) => {
            const b = iconButton(t().copy, 'copy', () => copy(v, b));
            return h('div', { cls: k === 'added' || k === 'removed' ? `diff ${k}` : '' }, h('dt', { title: k }, t().field[k] ?? k), h('dd', { tabindex: v.length > 500 ? '0' : null }, evidence(v, a.matched)), b);
          }),
          a.matched && !shown && h('div', {}, h('dt', {}, t().matched), h('dd', {}, h('mark', {}, a.matched))))),
        h('dl', { cls: 'meta' },
          [[t().result, t().status[a.status]], [t().time, formatTime(a.ts)], [t().ruleId, a.ruleId], a.also.length > 0 && [t().also, a.also.join(', ')], a.count > 1 && [t().count, String(a.count)],
            a.mitre && [t().technique, /^T\d{4}(\.\d{3})?$/.test(a.mitre) ? h('a', { href: `https://attack.mitre.org/techniques/${a.mitre.replace('.', '/')}/`, target: '_blank', rel: 'noopener noreferrer' }, a.mitre, icon('external-link')) : a.mitre],
            [t().alertId, a.id]].filter(Boolean).map(([k, v]) => h('div', {}, h('dt', {}, k), h('dd', {}, v))))));
    el.querySelector('.scroll').scrollTop = 0;
  };
  el.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' && e.altKey) go(1);
    if (e.key === 'ArrowUp' && e.altKey) go(-1);
  });
  draw();
}

/* ---- channels ---- */

const badge = (type) => h('span', { cls: `badge ${type}`, 'aria-hidden': 'true' }, t().badge[type] ?? icon('webhook'));
const channelEdit = (c) => ({ keep: c.keep, type: c.type, url: c.url, secret: c.secret, token: c.token, chatId: c.chatId, dropSecret: c.dropSecret && !c.secret });

function channelCard(c, i, bad) {
  const old = c.keep === null ? null : data.config.channels[c.keep];
  const err = (k) => ({ error: bad[`channels.${i}.${k}`], id: `ch-${i}-${k}` });
  const open = !old || editing.has(c) || (showErrors && Object.keys(bad).some((k) => k.startsWith(`channels.${i}.`)));
  const result = h('p', { role: 'status' });
  const show = () => {
    const r = tests.get(c);
    result.hidden = !r;
    result.className = `result ${r?.state ?? ''}`;
    result.replaceChildren(...flat([r && icon({ ok: 'circle-check', bad: 'circle-alert', wait: 'loader-circle' }[r.state]), r && h('span', { cls: 'wrap' }, r.text)]));
  };
  show();
  const test = button(t().test, { onclick: () => guard(async () => {
    test.disabled = true;
    tests.set(c, { state: 'wait', text: t().testing });
    show();
    try {
      const r = await call('POST', 'api/test-channel', { channel: channelEdit(c) });
      tests.set(c, r.ok ? { state: 'ok', text: t().sent } : { state: 'bad', text: r.error });
    } finally {
      test.disabled = false;
      show();
    }
  }) }, 'send');
  return h('section', { cls: 'card channel' },
    h('div', { cls: 'row' }, badge(c.type), h('div', { cls: 'grow' }, h('b', {}, t().types[c.type]), h('small', {}, old ? (old.site ?? `${t().chatId} ${old.chatId}`) : t().fresh)),
      old?.hasSecret && !c.dropSecret && chip('ok', t().signed, 'shield-check'), test,
      old && !open && button(t().edit, { id: `ch-${i}-edit`, onclick: () => { editing.add(c); render(); document.getElementById(`ch-${i}-${c.type === 'telegram' ? 'token' : 'url'}`).focus(); } }),
      iconButton(t().remove, 'trash-2', () => { draft.channels.splice(i, 1); render(); })),
    open && h('div', { cls: 'fieldset' },
      c.type === 'telegram'
        ? [field(t().token, secretInput(c, 'token', old?.hasToken), err('token')), field(t().chatId, input(c, 'chatId'), err('chatId'))]
        : field(t().url, secretInput(c, 'url', old?.hasUrl), err('url')),
      ['feishu', 'dingtalk', 'webhook'].includes(c.type) && field(t().secret, secretInput(c, 'secret', old?.hasSecret), { help: t().secretHelp, id: `ch-${i}-secret` }),
      old?.hasSecret && h('label', { cls: 'tick' }, h('input', { type: 'checkbox', id: `ch-${i}-drop`, checked: c.dropSecret, onchange: (e) => { c.dropSecret = e.target.checked; render(); } }), t().dropSecret)),
    result);
}

/* ---- agent ---- */

function chooseAgent(value) {
  const a = draft.agent;
  const old = data.config.agent;
  const same = value === old.backend;
  a.backend = value;
  a.path = same ? old.path : (usable(value)[0] ?? '');
  a.model = same ? old.model : value === 'claude' ? 'haiku' : '';
  a.effort = same ? old.effort : '';
  // For a first setup the subscription is the easier way in.
  a.auth = same ? old.auth : value === 'claude' && !old.keyNames.includes('ANTHROPIC_API_KEY') ? 'account' : 'apiKey';
  a.keyName = value === 'claude' ? 'ANTHROPIC_API_KEY' : (old.keyNames.find((k) => same || k !== 'ANTHROPIC_API_KEY') ?? '');
  a.keyValue = '';
  customModel = value === 'claude' && a.model !== '' && !MODELS.includes(a.model);
  trial = null;
  render();
}

function accountRow(bad) {
  const { path } = draft.agent;
  needAccount(path);
  const { info } = account;
  if (!path) return null;
  if (info === undefined) return h('div', { cls: 'account' }, h('span', { cls: 'avatar busy' }, icon('loader-circle')), h('span', { cls: 'grow soft' }, t().loadingAccount));
  if (info === null) return h('div', { cls: 'account' }, h('span', { cls: 'avatar' }, icon('circle-alert')), h('span', { cls: 'grow' }, t().noStatus), iconButton(t().refresh, 'refresh-cw', () => { needAccount(path, true); render(); }));
  if (!info.signedIn)
    return [h('div', { cls: 'account' }, h('span', { cls: 'avatar' }, icon('user-round')), h('div', { cls: 'grow' }, h('b', {}, t().signedOut), h('small', {}, t().signedOutText)), button(t().signIn, { cls: 'main', id: 'sign-in', onclick: () => signIn(path) }, 'log-in')), errorLine(bad['agent.account'])];
  const until = info.expires && !Number.isNaN(Date.parse(info.expires)) ? t().until(new Date(info.expires).toLocaleDateString(locale(), { dateStyle: 'medium' })) : '';
  return h('div', { cls: 'account' }, h('span', { cls: 'avatar on' }, (info.email[0] ?? 'C').toUpperCase()),
    h('div', { cls: 'grow' }, h('b', { cls: 'wrap' }, info.email || t().signedIn), h('small', {}, [t().signedIn, until].filter(Boolean).join(' · '))),
    info.plan && chip('accent', info.plan, 'sparkles'),
    button(t().signInAgain, { cls: 'ghost', onclick: () => signIn(path) }),
    button(t().signOut, { cls: 'ghost', onclick: () => guard(async () => {
      const r = await call('POST', 'api/account/logout', { path });
      account.info = r.ok ? r.account : account.info;
      toast(r.ok ? 'ok' : 'bad', r.ok ? t().signedOutNow : r.error);
      render();
    }) }, 'log-out'));
}

/** Claude Code makes the link and takes the code; this only shows one and passes on the other. */
function signIn(path) {
  let step = 'method';
  let method = 'claudeai';
  let url = '';
  let error = '';
  let working = false;
  let result = null;
  const el = dialog('modal', t().loginTitle, () => {
    if (step === 'code') void call('POST', 'api/account/cancel', {}).catch(() => {});
    render();
  });
  const work = (fn) => guard(async () => {
    working = true;
    error = '';
    draw();
    try {
      await fn();
    } finally {
      working = false;
      if (el.isConnected) draw();
    }
  });
  const getLink = () => work(async () => {
    const r = await call('POST', 'api/account/login', { path, method });
    if (r.ok) [step, url] = ['code', r.url];
    else [step, error] = ['method', r.error];
  });
  const submit = (code) => work(async () => {
    const r = await call('POST', 'api/account/code', { path, code });
    if (r.ok) {
      step = 'done';
      result = r.account;
      account = { path, info: r.account };
      trial = null;
    } else {
      error = r.retry ? t().codeCut : t().codeRefused + r.error;
      if (!r.retry) step = 'method';
    }
  });
  const draw = () => {
    const body = {
      method: () => [
        h('p', { cls: 'soft' }, t().loginLead),
        choices('method', t().account, method, ['claudeai', 'console'].map((m) => [m, t().methods[m], t().methodHelp[m]]), (m) => { method = m; }),
      ],
      code: () => {
        const copyLink = button(t().copyLink, { onclick: () => copy(url, copyLink) }, 'copy');
        const code = h('input', { id: 'login-code', type: 'text', cls: 'mono', autocomplete: 'off', spellcheck: 'false', placeholder: t().codeHint, 'aria-label': t().code, oninput: () => { finish.disabled = !code.value.trim(); }, onkeydown: (e) => { if (e.key === 'Enter' && code.value.trim() && !working) submit(code.value); } });
        const finish = button(working ? t().verifying : t().finish, { cls: 'main', disabled: true, onclick: () => submit(code.value) });
        return [h('ol', { cls: 'steps' },
          h('li', {}, h('b', {}, t().step1), h('div', { cls: 'row' }, h('a', { cls: 'btn main', href: url, target: '_blank', rel: 'noopener noreferrer' }, icon('external-link'), h('span', {}, t().openLink)), copyLink), h('small', {}, t().linkLife)),
          h('li', {}, h('b', {}, t().step2), h('div', { cls: 'row nowrap' }, code, finish)))];
      },
      done: () => h('div', { cls: 'success' }, icon('circle-check'), h('h3', {}, t().loginDone), h('p', {}, result?.email ? `${result.email}${result.plan ? ` · ${result.plan}` : ''}` : ''), h('p', { cls: 'soft' }, t().loginDoneText, isDirty() ? ` ${t().loginSave}` : '')),
    }[step]();
    el.replaceChildren(h('header', {}, h('h2', { cls: 'grow' }, t().loginTitle), iconButton(t().close, 'x', () => el.close())),
      h('div', { cls: 'scroll' }, body, error && h('p', { cls: 'result bad' }, icon('circle-alert'), h('span', { cls: 'wrap' }, error))),
      h('footer', {}, step === 'done' ? button(t().done, { cls: 'main', onclick: () => el.close() })
        : step === 'code' ? button(t().back, { cls: 'ghost', disabled: working, onclick: getLink }, 'refresh-cw')
          : [button(t().cancel, { cls: 'ghost', onclick: () => el.close() }), button(working ? t().gettingLink : t().getLink, { cls: 'main', disabled: working, onclick: getLink })]));
    if (step === 'code') {
      const code = el.querySelector('#login-code');
      code.disabled = working;
      code.focus();
    }
  };
  draw();
}

const agentEdit = () => {
  const { keyName, keyValue, ...agent } = draft.agent;
  return { ...agent, ...(keyName && keyValue ? { key: { name: keyName, value: keyValue } } : {}) };
};

const tryAgent = () => guard(async () => {
  trial = { state: 'wait', text: t().trying };
  render();
  try {
    const r = await call('POST', 'api/test-agent', { agent: agentEdit() });
    trial = r.ok ? { state: 'ok', text: t().tryOk((r.ms / 1000).toFixed(1), r.costUsd === null ? null : r.costUsd.toFixed(4)), detail: r.summary } : { state: 'bad', text: t().tryBad, detail: r.error };
  } catch (e) {
    trial = null;
    throw e;
  } finally {
    if (draft) render();
  }
});

function agentPage() {
  const a = draft.agent;
  const saved = data.config.agent;
  const bad = problems();
  const found = data.agents.filter((x) => x.backend === a.backend);
  const listed = found.some((x) => x.path === a.path) || !a.path ? found : [{ backend: a.backend, path: a.path, problem: null }, ...found];
  const keySet = saved.keyNames.includes(a.keyName);
  const model = customModel ? 'custom' : (a.model || 'haiku');
  const keyField = field(t().key, secretInput(a, 'keyValue', keySet), { error: bad['agent.key'], id: 'agent-key' });
  const number = (label, key, unit, props, help) => field(label, h('div', { cls: 'unit' }, input(a, key, { type: 'number', id: `agent-${key}`, ...props }), h('span', {}, unit)), { help, error: bad[`agent.${key}`] });
  return [
    lead(t().agentLead),
    a.backend === saved.backend && data.agentRun?.error && h('p', { cls: 'result bad' }, icon('circle-alert'), h('span', { cls: 'wrap' }, `${t().lastFailed(ago(data.agentRun.ts))}${lang === 'zh' ? '：' : ': '}${data.agentRun.error}`)),
    card(t().choose, {}, choices('backend', t().choose, a.backend, [['none', t().none, t().noneHelp, 'shield-check'], ['claude', t().claude, t().claudeHelp, 'sparkles'], ['pi', t().pi, t().piHelp, 'terminal']], chooseAgent)),
    a.backend !== 'none' && listed.every((x) => x.problem) && listed.length === 0 && card(t().program, {}, h('p', {}, t().notFound), command(INSTALL[a.backend]), errorLine(bad['agent.path'])),
    a.backend === 'claude' && listed.length > 0 && card(t().account, { extra: segmented('auth', t().account, a.auth, [['account', t().byAccount], ['apiKey', t().byKey]], (v) => { a.auth = v; trial = null; render(); }) },
      a.auth === 'account' ? accountRow(bad) : keyField),
    a.backend === 'claude' && listed.length > 0 && card(t().model, {},
      choices('model', t().model, model, [...MODELS, 'custom'].map((m) => [m, ...t().models[m]]), (m) => { customModel = m === 'custom'; a.model = customModel ? '' : m; render(); if (customModel) document.getElementById('agent-model').focus(); }),
      customModel && field(t().modelId, input(a, 'model', { maxlength: '200', cls: 'mono', placeholder: 'claude-…' }), { id: 'agent-model' })),
    a.backend === 'pi' && listed.length > 0 && card(t().model, {}, h('div', { cls: 'fieldset' }, field(t().model, input(a, 'model', { maxlength: '200', cls: 'mono' }), { help: t().modelPi, id: 'agent-model' }), field(t().keyName, input(a, 'keyName', { cls: 'mono' }), { help: t().keyNameHelp, error: bad['agent.keyName'], id: 'agent-keyName' }), keyField)),
    a.backend !== 'none' && listed.length > 0 && [
      card(t().effort, { extra: segmented('effort', t().effort, a.effort, EFFORTS[a.backend].map((v) => [v, t().efforts[v || 'default']]), (v) => { a.effort = v; drawBar(); }) }, h('p', { cls: 'soft' }, t().effortHelp(a.backend === 'claude'))),
      card(t().tryIt, { cls: 'try', extra: button(t().tryIt, { id: 'try', disabled: trial?.state === 'wait' || (a.backend === 'claude' && a.auth === 'account' && account.info?.signedIn !== true), onclick: tryAgent }, 'plug') }, h('p', { cls: 'soft' }, t().tryLead),
        trial && h('div', { cls: `result ${trial.state}`, role: 'status' }, icon({ ok: 'circle-check', bad: 'circle-alert', wait: 'loader-circle' }[trial.state]), h('div', { cls: 'wrap' }, h('b', {}, trial.text), trial.detail && h('p', {}, trial.detail)))),
      card(t().limitsTitle, {}, h('div', { cls: 'fieldset' }, number(t().perHour, 'maxPerHour', t().perHourUnit, { min: '0', max: '1000', step: '1' }), a.backend === 'claude' && number(t().budget, 'maxBudgetUsd', t().budgetUnit, { min: '0.01', max: '100', step: '0.01' }, a.auth === 'account' ? t().budgetHelp : ''))),
      card(t().program, { sub: t().programHelp }, h('div', { cls: 'programs' }, listed.map((x) => h('label', { cls: `choice ${x.problem ? 'off' : ''}` },
        h('input', { type: 'radio', name: 'program', id: `program-${x.path}`, disabled: Boolean(x.problem) && x.path !== saved.path, checked: a.path === x.path, onchange: () => { a.path = x.path; trial = null; render(); } }),
        h('span', { cls: 'grow wrap' }, h('code', {}, x.path), x.problem && h('small', {}, t().refused, x.problem)), x.path === saved.path && a.backend === saved.backend && chip('ok', t().current), h('i', { cls: 'radio' })))), errorLine(bad['agent.path'])),
      card(t().privacy, {}, h('p', { cls: 'soft' }, t().consent), h('label', { cls: 'tick' }, h('input', { type: 'checkbox', id: 'agree', checked: agreed, onchange: (e) => { agreed = e.target.checked; drawBar(); } }), t().agree), errorLine(bad['agent.agree'])),
    ],
  ];
}

/* ---- daily inspection ---- */

const working = (d) => Boolean(d.inspection.running || d.inspection.requested);
const shortTime = (ts) => new Date(ts).toLocaleString(locale(), { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });

/** [colour, title, icon] of one inspection. */
function verdictOf(r) {
  const x = t().inspect;
  if (r.error) return ['bad', x.failed, 'circle-alert'];
  if (!r.findings.length) return ['ok', x.clean, 'circle-check'];
  const serious = r.findings.filter((f) => f.severity !== 'low').length;
  if (!serious) return ['', x.minor(r.findings.length), 'info'];
  return [r.findings.some((f) => ['critical', 'high'].includes(f.severity)) ? 'bad' : 'warn', x.found(r.findings.length), 'triangle-alert'];
}

const findingRows = (r) => h('ul', { cls: 'rows' }, r.findings.map((f) => {
  const a = alerts.find((y) => y.id === f.alertId);
  const body = [sev(f.severity), h('span', { cls: 'grow' }, h('b', {}, f.title), a?.analysis && h('span', { cls: 'why' }, a.analysis.summary)), f.repeat && h('span', { cls: 'note' }, t().inspect.repeat)];
  return h('li', {}, a ? h('button', { type: 'button', cls: 'alert', id: `alert-${a.id}`, onclick: () => openAlert(a.id) }, body, icon('chevron-right', 'go')) : h('div', { cls: 'alert' }, body));
}));

function checkedList(r) {
  const x = t().inspect;
  return [
    h('div', { cls: 'checked' }, h('h3', {}, x.checked), h('div', { cls: 'chips' }, Object.keys(x.sections).filter((k) => r.checked[k]).map((k) => h('span', { cls: 'chip' }, icon(SECTION_ICON[k]), x.sections[k], h('em', {}, String(r.checked[k])))))),
    r.gaps.length > 0 && h('details', { cls: 'gaps' }, h('summary', {}, icon('eye-off'), x.gaps(r.gaps.length)),
      h('ul', {}, r.gaps.map((g) => h('li', { title: g }, x.gap[g.split(':')[0]] ?? g))), !data.service && h('small', {}, x.gapsText)),
  ];
}

const facts = (r) => [`${ago(r.ts)}`, r.manual && t().inspect.byHand, t().inspect.took(Math.max(1, Math.round(r.ms / 1000))), r.costUsd !== null && t().inspect.cost(r.costUsd.toFixed(2) === '0.00' ? '0.01' : r.costUsd.toFixed(2))].filter(Boolean).join(' · ');

/** The latest result. Redrawn in place while it runs, so that a form below keeps what was typed. */
function drawInspection() {
  const box = document.getElementById('inspection');
  if (!box) return;
  const x = t().inspect;
  const { next, history, requested, running } = data.inspection;
  const [last] = history;
  const off = data.config.agent.backend === 'none';
  const up = data.status.running;
  const [tone, title, text] = off ? ['warn', x.off, x.offText]
    : working(data) ? ['busy', x.working, requested && !running ? x.waitingText : x.workingText]
      : !last ? ['warn', x.never, up ? x.neverText : x.idle]
        : [verdictOf(last)[0] || 'warn', verdictOf(last)[1], facts(last)];
  const when = off || working(data) ? '' : next === null ? x.noNext : next <= Date.now() ? (up ? x.soon : '') : x.next(shortTime(next));
  const run = button(last ? x.again : x.now, { cls: 'main', id: 'inspect-now', disabled: !up || working(data), onclick: () => guard(async () => {
    run.disabled = true;
    const r = await call('POST', 'api/inspect', {});
    if (!r.ok) toast('bad', r.code === 'no-agent' ? x.off : x.idle);
    await load(true);
    drawInspection();
    follow();
  }) }, working(data) ? 'loader-circle' : 'play');
  box.className = `card hero inspection ${tone}`;
  box.replaceChildren(...flat([
    h('div', { cls: 'hero-top' }, h('div', { cls: 'orb' }, icon(working(data) ? 'loader-circle' : 'scan-search')),
      h('div', { cls: 'grow', role: 'status' }, h('h2', {}, title), h('p', {}, text), when && h('small', {}, when)),
      off ? h('a', { cls: 'btn main', href: '#agent' }, icon('bot'), h('span', {}, x.enable)) : run),
    last && !off && [
      h('div', { cls: 'said' }, last.error ? [h('p', { cls: 'wrap' }, last.error), h('p', { cls: 'soft' }, x.failedHint)] : h('p', { cls: 'wrap' }, last.summary)),
      last.findings.length > 0 && findingRows(last),
      !last.error && h('div', { cls: 'scope' }, checkedList(last)),
    ],
  ]));
}

let followTimer;
/** Looks more often while an inspection runs. */
function follow() {
  clearTimeout(followTimer);
  if (data && (working(data) || data.update.checking)) followTimer = setTimeout(() => guard(refresh), 2000);
}

/** What the server's whole hours are on the reader's clock. */
function localHours() {
  const zone = data.inspection.timezone;
  const there = new Intl.DateTimeFormat('en-GB', { timeZone: zone, hour: '2-digit', minute: '2-digit', hour12: false });
  const out = {};
  const from = Math.floor(Date.now() / 900_000) * 900_000;
  for (let i = 0; i < 96; i++) {
    const [hour, minute] = there.format(from + i * 900_000).split(':').map(Number);
    if (minute === 0) out[hour % 24] = new Date(from + i * 900_000).toLocaleTimeString(locale(), { hour: '2-digit', minute: '2-digit', hour12: false });
  }
  return out;
}

function inspectionSettings() {
  const x = t().inspect;
  const d = draft.inspection;
  const claude = draft.agent.backend !== 'pi';
  const hours = localHours();
  const label = (i) => { const clock = `${String(i).padStart(2, '0')}:00`; return hours[i] && hours[i] !== clock ? `${clock} (${x.yours(hours[i])})` : clock; };
  const known = d.model === '' || MODELS.includes(d.model);
  const notes = h('textarea', { id: 'inspect-notes', rows: '3', maxlength: '2000', placeholder: x.notesHint, oninput: (e) => { d.notes = e.target.value; drawBar(); } });
  notes.value = d.notes;
  return card(x.settings, {}, h('div', { cls: 'settings' },
    h('label', {}, h('span', { cls: 'grow' }, h('b', {}, x.time), h('small', {}, x.timeHelp(data.inspection.timezone))),
      select(String(d.hour), [['null', x.never2], ...Array.from({ length: 24 }, (_, i) => [String(i), label(i)])], (v) => { d.hour = v === 'null' ? null : Number(v); drawBar(); })),
    h('div', {}, h('span', { cls: 'grow' }, h('b', {}, x.model), h('small', {}, claude ? x.modelHelp : x.samePi)),
      claude && segmented('inspect-model', x.model, d.model || 'sonnet', [...MODELS.map((m) => [m, t().models[m][0]]), ...(known ? [] : [[d.model, d.model]])], (v) => { d.model = v === 'sonnet' && data.config.inspection.model === '' ? '' : v; drawBar(); })),
    claude && h('label', {}, h('span', { cls: 'grow' }, h('b', {}, x.budget), h('small', {}, x.budgetHelp), errorLine(problems()['inspect.maxBudgetUsd'])),
      h('div', { cls: 'unit' }, input(d, 'maxBudgetUsd', { type: 'number', id: 'inspect-budget', min: '0.01', max: '100', step: '0.01' }), h('span', {}, t().budgetUnit))),
    h('label', { cls: 'tall' }, h('b', {}, x.notes), h('small', {}, x.notesHelp), notes)));
}

function inspectionHistory() {
  const past = data.inspection.history.slice(1);
  return past.length > 0 && card(t().inspect.history, { cls: 'flush' }, h('ul', { cls: 'rows' }, past.map((r) => {
    const [tone, title, name] = r.error ? ['bad', t().inspect.unfinished, 'circle-alert'] : verdictOf(r);
    return h('li', {}, h('details', { cls: 'past' }, h('summary', {}, chip(tone, title, name), h('span', { cls: 'grow clip' }, r.error ?? r.summary), h('time', { title: formatTime(r.ts) }, shortTime(r.ts))),
      h('div', { cls: 'said' }, h('p', { cls: 'wrap' }, r.error ?? r.summary), h('small', {}, facts(r))), r.findings.length > 0 && findingRows(r)));
  })));
}

/* ---- rules ---- */

const GROUP = (r) => (['hostdog-tampered', 'collector-down'].includes(r.id) ? 'self' : /^(ssh|log|priv|sudo|user)\./.test(r.event) ? 'login' : r.event.split('.')[0]);

function ruleGroups() {
  const q = ruleQuery.trim().toLowerCase();
  const off = new Set(draft.disabledRules);
  const out = Object.keys(t().groups).flatMap((g) => {
    const all = data.rules.filter((r) => GROUP(r) === g);
    const shown = all.filter((r) => !q || `${r.id} ${r.title.zh} ${r.title.en} ${r.mitre ?? ''}`.toLowerCase().includes(q));
    if (!shown.length) return [];
    const count = h('span', { cls: 'sub' });
    const recount = () => { count.textContent = t().enabledOf(all.filter((r) => !draft.disabledRules.includes(r.id)).length, all.length); };
    recount();
    return [card(t().groups[g], { cls: 'flush', extra: count }, h('ul', { cls: 'rows' }, shown.map((r) => h('li', {}, h('label', { cls: 'rule' },
      h('input', { type: 'checkbox', role: 'switch', cls: 'switch', id: `rule-${r.id}`, checked: !off.has(r.id), onchange: (e) => {
        // Kept in the original order, so that switching off and on again counts as no change.
        const set = new Set(draft.disabledRules);
        if (e.target.checked) set.delete(r.id); else set.add(r.id);
        const before = data.config.disabledRules;
        draft.disabledRules = [...before.filter((x) => set.has(x)), ...[...set].filter((x) => !before.includes(x)).sort()];
        recount();
        drawBar();
      } }),
      h('span', { cls: 'grow' }, h('b', {}, r.title[lang]), h('code', {}, r.mitre ? `${r.id}  ·  ${r.mitre}` : r.id)), sev(r.severity))))))];
  });
  return out.length ? out : [h('section', { cls: 'card' }, empty('search', t().noRules, t().noRulesText))];
}

const searchBox = (id, label, value, oninput) => h('label', { cls: 'search' }, icon('search'), h('input', { type: 'search', id, value, placeholder: label, 'aria-label': label, oninput: (e) => oninput(e.target.value) }));

/* ---- pages ---- */

const PAGES = {
  overview() {
    needAccount(savedAccountPath());
    return [
      data.status.waiting > 0 && h('p', { cls: 'result bad' }, icon('circle-alert'), t().waiting(data.status.waiting)),
      updateBanner(), hero(), tiles(),
      h('div', { cls: 'split' }, chart(), checklist()),
      card(t().recent, { cls: 'flush', extra: alerts.length > 0 && h('a', { cls: 'link', href: '#alerts', onclick: () => { level = 'all'; query = ''; } }, t().viewAll) },
        alerts.length ? alertRows(alerts.slice(0, 6)) : empty('shield-check', t().noAlerts, t().noAlertsText)),
    ];
  },

  alerts() {
    const list = h('section', { cls: 'card flush' });
    const draw = () => {
      const shown = filtered();
      list.replaceChildren(shown.length ? alertRows(shown) : alerts.length ? empty('search', t().noneHere, t().noneHereText) : empty('shield-check', t().noAlerts, t().noAlertsText));
    };
    draw();
    const count = (l) => h('em', {}, String(l === 'all' ? alerts.length : alerts.filter((a) => a.severity === l).length));
    return [
      h('div', { cls: 'toolbar' },
        segmented('level', t().nav.alerts, level, ['all', ...LEVELS].map((l) => [l, l === 'all' ? t().all : t().sev[l], count(l)]), (l) => { level = l; draw(); }),
        searchBox('alert-search', t().search, query, (v) => { query = v; draw(); })),
      list,
    ];
  },

  inspect() {
    queueMicrotask(drawInspection);
    return [lead(t().inspect.lead), h('section', { id: 'inspection', cls: 'card hero inspection' }), inspectionSettings(), inspectionHistory()];
  },

  channels() {
    const bad = problems();
    return [
      lead(t().channelsLead),
      draft.channels.length ? draft.channels.map((c, i) => channelCard(c, i, bad)) : h('section', { cls: 'card' }, empty('send', t().noChannel, t().noChannelText)),
      card(t().addChannel, {}, h('div', { cls: 'providers' }, Object.keys(t().types).map((type) => h('button', { type: 'button', id: `add-${type}`, onclick: () => {
        draft.channels.push({ keep: null, type, url: '', secret: '', token: '', chatId: '', dropSecret: false });
        render();
        document.getElementById(`ch-${draft.channels.length - 1}-${type === 'telegram' ? 'token' : 'url'}`).focus();
      } }, badge(type), h('span', { cls: 'grow' }, h('b', {}, t().types[type]), h('small', {}, t().typeHelp[type])), icon('plus', 'go'))))),
      card(t().message, {}, h('div', { cls: 'settings' },
        h('div', {}, h('span', { cls: 'grow' }, h('b', {}, t().minNotify), h('small', {}, t().minHelp)), segmented('min', t().minNotify, draft.minNotify, [...LEVELS, 'info'].map((l) => [l, t().sev[l]]), (v) => { draft.minNotify = v; drawBar(); })),
        h('div', {}, h('b', { cls: 'grow' }, t().alertLang), segmented('alert-lang', t().alertLang, draft.lang, [['zh', '中文'], ['en', 'English']], (v) => { draft.lang = v; drawBar(); })),
        h('label', {}, h('b', { cls: 'grow' }, t().digest), select(String(draft.digestHour), [['null', t().noDigest], ...Array.from({ length: 24 }, (_, i) => [String(i), t().at(i)])], (v) => { draft.digestHour = v === 'null' ? null : Number(v); drawBar(); })))),
    ];
  },

  agent: agentPage,

  rules() {
    const list = h('div', { cls: 'groups' });
    const draw = () => list.replaceChildren(...ruleGroups());
    draw();
    return [h('div', { cls: 'toolbar' }, lead(t().rulesLead), searchBox('rule-search', t().searchRules, ruleQuery, (v) => { ruleQuery = v; draw(); })), list];
  },
};

/* ---- saving ---- */

async function saveDraft() {
  const bad = Object.keys(problems());
  if (bad.length) {
    showErrors = true;
    problem = t().fix;
    // Go to the page that has the first problem.
    const where = bad[0].split('.')[0];
    if (page() !== where) location.hash = where; // redraws
    else render();
    document.querySelector('.error')?.scrollIntoView({ block: 'center' });
    return;
  }
  busy = true;
  drawBar();
  try {
    const r = await call('POST', 'api/config', { ...draft, revision: data.revision, agent: agentEdit(), channels: draft.channels.map(channelEdit) });
    if (r.ok) {
      await load();
      loadDraft();
      toast('ok', r.restarted ? t().savedRestarted : data.status.running ? t().savedLive : t().saved);
    } else {
      problem = r.code === 'conflict' ? t().conflict : (r.code === 'rolled-back' ? t().rolledBack : t().invalid) + (r.error ?? '');
      if (r.code === 'rolled-back') data.revision = (await call('GET', 'api/state')).revision;
    }
  } finally {
    busy = false;
  }
  render();
}

function drawBar() {
  if (!draft || !shell) return;
  const { bar } = shell;
  if (problem === t().fix && !Object.keys(problems()).length) problem = null;
  bar.hidden = !isDirty() && !busy;
  if (bar.hidden) return;
  bar.className = `bar ${problem && !busy ? 'bad' : ''}`;
  bar.replaceChildren(icon(busy ? 'loader-circle' : problem ? 'circle-alert' : 'info'),
    h('span', { cls: 'grow wrap' }, busy ? (data.service ? t().savingRestart : t().saving) : (problem ?? t().dirty)),
    button(t().discard, { cls: 'ghost', disabled: busy, onclick: () => guard(async () => { await load(); loadDraft(); render(); }) }),
    button(data.service ? t().saveRestart : t().save, { cls: 'main', disabled: busy, onclick: () => guard(saveDraft) }));
}

/* ---- frame ---- */

let shell;

function themeButton() {
  const current = document.documentElement.dataset.theme ?? 'system';
  const next = { system: 'light', light: 'dark', dark: 'system' }[current];
  return iconButton(t().theme[current], { system: 'monitor', light: 'sun', dark: 'moon' }[current], () => {
    if (next === 'system') delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem('hostdog-theme', next);
    } catch {
      // storage is blocked: the choice lasts until the page is reloaded
    }
    render();
  }, { id: 'theme' });
}

function drawFrame() {
  const current = page();
  const urgent = data.last24h.critical + data.last24h.high;
  const link = (k) => h('a', { href: `#${k}`, 'aria-current': current === k ? 'page' : null }, icon(NAV[k]), h('span', { cls: 'long grow' }, t().nav[k]), h('span', { cls: 'short' }, t().navShort[k]), k === 'alerts' && urgent > 0 && h('em', {}, String(urgent)));
  const [state, , text] = agentState();
  shell.side.replaceChildren(
    h('a', { cls: 'brand', href: '#overview' }, h('span', { cls: 'mark' }, logo()), h('span', {}, h('b', {}, 'hostdog'), h('small', {}, t().tagline))),
    h('nav', { 'aria-label': t().menu }, h('small', {}, t().groupWatch), link('overview'), link('alerts'), link('inspect'), h('small', {}, t().groupSetup), link('channels'), link('agent'), link('rules')),
    h('div', { cls: 'mini' },
      h('div', { title: data.host }, icon('terminal'), h('span', { cls: 'grow clip' }, data.host)),
      h('div', {}, h('i', { cls: `dot ${data.status.running ? 'ok' : 'bad'}` }), h('span', { cls: 'grow' }, t().monitor), h('span', {}, data.status.running ? t().on : t().off)),
      h('div', { title: text }, h('i', { cls: `dot ${{ ok: 'ok', bad: 'bad', todo: '' }[state]}` }), h('span', { cls: 'grow' }, 'Agent'), h('span', { cls: 'clip' }, data.config.agent.backend === 'none' ? t().state.disabled : t()[data.config.agent.backend])),
      h('button', { type: 'button', cls: 'version', id: 'version', title: t().update.title, onclick: openUpdate }, h('span', { cls: 'grow' }, `v${data.version}`), data.update.available ? h('em', {}, t().update.can) : t().update.check)));
  shell.top.replaceChildren(h('span', { cls: 'mark phone' }, logo()), h('h1', { tabindex: '-1', 'aria-label': t().nav[current] }, h('span', { cls: 'long' }, t().nav[current]), h('span', { cls: 'short' }, t().navShort[current])), h('span', { cls: 'grow' }),
    offline ? h('span', { cls: 'live bad', id: 'offline' }, icon('loader-circle'), h('span', {}, t().reconnecting))
      : h('span', { cls: `live ${data.status.running ? 'ok' : 'bad'}` }, h('i', { cls: 'dot' }), h('span', {}, data.status.running ? t().on : t().off)),
    iconButton(t().refresh, 'refresh-cw', () => guard(async () => { await load(); if (!isDirty()) loadDraft(); if (savedAccountPath()) needAccount(savedAccountPath(), true); render(); }), { id: 'refresh' }),
    iconButton(t().language, 'languages', () => { lang = lang === 'zh' ? 'en' : 'zh'; sessionStorage.setItem('lang', lang); render(); }, { id: 'language' }), themeButton(),
    ...flat([data.access === 'password' && iconButton(t().gate.menu, 'key-round', openAccess, { id: 'access' })]));
}

/** Redraws everything from the current state. Focus and the text cursor stay where they were. */
function render(entering = false) {
  if (!draft) return;
  const focused = document.activeElement?.id;
  const { selectionStart, selectionEnd } = document.activeElement ?? {};
  document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
  document.title = `${t().nav[page()]} - hostdog`;
  if (!shell) {
    shell = { side: h('aside', {}), top: h('header', { cls: 'top' }), main: h('main', {}), bar: h('div', { cls: 'bar', role: 'status', 'aria-live': 'polite', hidden: true }) };
    app.replaceChildren(shell.side, h('div', { cls: 'body' }, shell.top, shell.main), shell.bar);
  }
  drawFrame();
  const content = h('div', { cls: `page ${page()} ${entering ? 'enter' : ''}` }, PAGES[page()]());
  shell.main.replaceChildren(content);
  drawBar();
  if (entering) {
    scrollTo(0, 0);
    shell.top.querySelector('h1').focus({ preventScroll: true });
  } else if (focused && !document.querySelector('dialog[open]')) {
    const el = document.getElementById(focused);
    el?.focus({ preventScroll: true });
    if (selectionStart != null && el?.setSelectionRange && /^(text|search|password|textarea)$/.test(el.type)) el.setSelectionRange(selectionStart, selectionEnd);
  }
}

/* ---- start ---- */

let poll;

/** Keeps the page current without counting as activity. */
async function refresh() {
  if (document.hidden || busy || updating) return;
  const known = new Set(alerts.map((a) => a.id));
  const before = data;
  const back = offline;
  await load(true);
  // The program was updated from elsewhere: this page belongs to the old version.
  if (data.version !== before.version && !isDirty()) {
    sessionStorage.setItem('updated', data.version);
    return location.reload();
  }
  if (back) drawFrame();
  follow();
  drawUpdate();
  const fresh = alerts.find((a) => !known.has(a.id) && ['critical', 'high'].includes(a.severity));
  if (fresh) toast('news', t().newAlert + fresh.title[lang], { label: t().open, run: () => openAlert(fresh.id) });
  if (working(before) && !working(data)) {
    const [last] = data.inspection.history;
    if (last) toast(last.error || last.findings.length ? 'news' : 'ok', last.error ? t().inspect.doneFailed : last.findings.length ? t().inspect.doneFound(last.findings.length) : t().inspect.doneClean, page() === 'inspect' ? undefined : { label: t().open, run: () => { location.hash = 'inspect'; } });
  }
  // While something is being edited, only the parts outside the form change.
  if (isDirty()) {
    data = { ...data, revision: before.revision, config: before.config };
    drawInspection();
    return drawFrame();
  }
  if (data.revision !== before.revision) loadDraft();
  const calm = (d) => JSON.stringify({ ...d, status: { ...d.status, lastSeen: null } });
  if (calm(data) !== calm(before) || page() === 'overview') render();
}

async function start() {
  const [, kind, token] = /^#(token|setup)=([\w-]+)$/.exec(location.hash) ?? [];
  // Take the token out of the address bar and history before anything else.
  if (kind) history.replaceState(null, '', '#overview');
  if (kind === 'token') keepSession((await call('POST', 'api/login', { token })).session, false);
  // Kept until it is used, so that reloading the page does not lose it.
  if (kind === 'setup') sessionStorage.setItem('setup', token);
  const setup = sessionStorage.getItem('setup');
  if (setup) {
    if ((await call('POST', 'api/password', { setup })).ok) return setupPage(setup);
    sessionStorage.removeItem('setup');
    if (kind) return dead(t().gate.usedTitle, t().gate.usedText, [command('hostdog ui password'), button(t().gate.signIn, { onclick: () => location.reload() }, 'log-in')]);
  }
  await load(); // without a session, the answer says how to sign in
  // Until something is saved there is no chosen language, so stay with the browser's.
  if (!sessionStorage.getItem('lang') && data.revision !== 'none') lang = data.config.lang;
  loadDraft();
  render(true);
  clearInterval(poll);
  poll = setInterval(() => guard(refresh), 10_000);
  const updated = sessionStorage.getItem('updated');
  sessionStorage.removeItem('updated');
  if (updated) toast('ok', t().update.done(updated));
  follow();
}

addEventListener('hashchange', () => {
  if (/^#(token|setup)=/.test(location.hash)) location.reload(); // a link opened in this tab
  else if (draft) render(true);
});
addEventListener('beforeunload', (e) => { if (isDirty()) e.preventDefault(); });
guard(start);
