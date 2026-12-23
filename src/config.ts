import { accessSync, constants, readFileSync } from 'node:fs';
import { homedir, hostname } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isSeverity } from './types.ts';
import type { Lang, Severity } from './types.ts';

export const SYSTEM_CONFIG = '/etc/hostdog/config.json';
export const SYSTEM_STATE = '/var/lib/hostdog';
export const INSTALL_DIR = '/opt/hostdog';
export const PACKAGE_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const BUILTIN_RULES = join(PACKAGE_ROOT, 'rules', 'default.json');

export const CHANNEL_TYPES = ['feishu', 'dingtalk', 'wecom', 'telegram', 'slack', 'webhook'] as const;
export type ChannelType = (typeof CHANNEL_TYPES)[number];

export interface ChannelConfig {
  type: ChannelType;
  url?: string;
  secret?: string;
  token?: string;
  chatId?: string;
}

export const BACKENDS = ['none', 'claude', 'pi'] as const;
export type Backend = (typeof BACKENDS)[number];

/** How hard the model thinks, in each program's own words. */
export const EFFORTS: Record<Exclude<Backend, 'none'>, readonly string[]> = {
  claude: ['low', 'medium', 'high', 'xhigh', 'max'],
  pi: ['off', 'minimal', 'low', 'medium', 'high', 'xhigh'],
};

/** Claude Code only. "account": the account signed in with "hostdog login" or in the web page. */
export const AUTHS = ['apiKey', 'account'] as const;

export interface AgentConfig {
  backend: Backend;
  /** Absolute path of the claude or pi executable. */
  path: string;
  model: string;
  /** One of EFFORTS. Empty: the default of the program and model. The daily inspection uses it too. */
  effort: string;
  auth: (typeof AUTHS)[number];
  /** Extra environment for the Agent process only, such as ANTHROPIC_API_KEY. */
  env: Record<string, string>;
  timeoutSec: number;
  maxPerHour: number;
  /** Claude Code only. */
  maxBudgetUsd: number;
}

export interface Config {
  lang: Lang;
  host: string;
  minNotify: Severity;
  agent: AgentConfig;
  channels: ChannelConfig[];
  collectors: {
    journal: { enabled: boolean };
    process: { enabled: boolean; intervalSec: number };
    network: { enabled: boolean; intervalSec: number };
    files: { enabled: boolean; intervalSec: number; paths: string[] };
  };
  rules: { disable: string[]; dir: string };
  /** Local hour (0-23) of the daily digest, or null for none. */
  digestHour: number | null;
  /** The Agent's daily look at the whole machine, with the model and effort set in agent. Needs agent.backend. */
  inspection: {
    /** Local hour (0-23), or null for none. */
    hour: number | null;
    /** Claude Code only. */
    maxBudgetUsd: number;
    /** What is normal on this machine, in the administrator's words. Given to the Agent as trusted. */
    notes: string;
  };
  retentionDays: number;
  /** Asks npm once a day whether there is a newer version. It is only installed when someone asks for it. */
  updateCheck: boolean;
}

export const MAX_NOTES = 2000;

export class ConfigError extends Error {}

export function defaultConfig(): Config {
  const locale = process.env['LC_ALL'] || process.env['LANG'] || '';
  return {
    lang: locale.toLowerCase().startsWith('zh') ? 'zh' : 'en',
    host: hostname(),
    minNotify: 'medium',
    agent: { backend: 'none', path: '', model: '', effort: '', auth: 'apiKey', env: {}, timeoutSec: 120, maxPerHour: 20, maxBudgetUsd: 0.1 },
    channels: [],
    collectors: {
      journal: { enabled: true },
      process: { enabled: true, intervalSec: 2 },
      network: { enabled: true, intervalSec: 5 },
      files: { enabled: true, intervalSec: 15, paths: [] },
    },
    rules: { disable: [], dir: '/etc/hostdog/rules.d' },
    digestHour: 9,
    inspection: { hour: 4, maxBudgetUsd: 0.5, notes: '' },
    retentionDays: 30,
    updateCheck: true,
  };
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Overlays `raw` on the defaults. Unknown keys and wrong types are errors, so typos do not silently disable anything. */
function overlay(base: unknown, raw: unknown, path: string): unknown {
  if (isObject(base) && path !== 'agent.env') {
    if (!isObject(raw)) throw new ConfigError(`${path || 'config'}: must be an object`);
    const out: Record<string, unknown> = { ...base };
    for (const [k, v] of Object.entries(raw)) {
      const at = path ? `${path}.${k}` : k;
      if (!Object.hasOwn(base, k)) throw new ConfigError(`${at}: unknown setting`);
      out[k] = overlay(base[k], v, at);
    }
    return out;
  }
  if ((path === 'digestHour' || path === 'inspection.hour') && raw === null) return null;
  if (Array.isArray(base) !== Array.isArray(raw) || typeof base !== typeof raw) throw new ConfigError(`${path}: wrong type`);
  return raw;
}

function range(v: number, min: number, max: number, path: string): void {
  if (!Number.isFinite(v) || v < min || v > max) throw new ConfigError(`${path}: must be between ${min} and ${max}`);
}

function checkUrl(url: string | undefined, path: string, allowHttp: boolean): void {
  let u: URL;
  try {
    u = new URL(url ?? '');
  } catch {
    throw new ConfigError(`${path}.url: not a valid URL`);
  }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(allowHttp && u.protocol === 'http:' && local))
    throw new ConfigError(`${path}.url: must use https`);
}

export function checkChannel(c: unknown, path: string): asserts c is ChannelConfig {
  if (!isObject(c) || !CHANNEL_TYPES.includes(c['type'] as ChannelType))
    throw new ConfigError(`${path}.type: must be one of ${CHANNEL_TYPES.join(', ')}`);
  for (const [k, v] of Object.entries(c)) {
    if (!['type', 'url', 'secret', 'token', 'chatId'].includes(k)) throw new ConfigError(`${path}.${k}: unknown setting`);
    if (typeof v !== 'string') throw new ConfigError(`${path}.${k}: must be a string`);
  }
  if (c['type'] === 'telegram') {
    if (!/^\d+:[\w-]+$/.test(String(c['token'] ?? ''))) throw new ConfigError(`${path}.token: not a Telegram bot token`);
    if (!c['chatId']) throw new ConfigError(`${path}.chatId: missing`);
  } else {
    checkUrl(c['url'] as string | undefined, path, c['type'] === 'webhook');
  }
}

/** Up to 0.4 the inspection had its own model. Files saved then still have it, and must not stop the service after an update. */
function withoutOldSettings(raw: unknown): unknown {
  if (!isObject(raw) || !isObject(raw['inspection'])) return raw;
  const { model: _, ...inspection } = raw['inspection'];
  return { ...raw, inspection };
}

export function parseConfig(raw: unknown): Config {
  const c = overlay(defaultConfig(), withoutOldSettings(raw), '') as Config;
  if (c.lang !== 'en' && c.lang !== 'zh') throw new ConfigError('lang: must be "en" or "zh"');
  if (!isSeverity(c.minNotify)) throw new ConfigError('minNotify: must be info, low, medium, high or critical');
  if (!BACKENDS.includes(c.agent.backend)) throw new ConfigError(`agent.backend: must be one of ${BACKENDS.join(', ')}`);
  if (!AUTHS.includes(c.agent.auth)) throw new ConfigError(`agent.auth: must be one of ${AUTHS.join(', ')}`);
  if (c.agent.backend !== 'none' && !c.agent.path.startsWith('/')) throw new ConfigError('agent.path: must be an absolute path');
  if (c.agent.model.startsWith('-')) throw new ConfigError('agent.model: must not start with "-"');
  const efforts = c.agent.backend === 'none' ? [...new Set(Object.values(EFFORTS).flat())] : EFFORTS[c.agent.backend];
  if (c.agent.effort !== '' && !efforts.includes(c.agent.effort)) throw new ConfigError(`agent.effort: must be empty or one of ${efforts.join(', ')}`);
  if (!isObject(c.agent.env) || Object.values(c.agent.env).some((v) => typeof v !== 'string'))
    throw new ConfigError('agent.env: must map names to strings');
  range(c.agent.timeoutSec, 10, 900, 'agent.timeoutSec');
  range(c.agent.maxPerHour, 0, 1000, 'agent.maxPerHour');
  range(c.agent.maxBudgetUsd, 0.01, 100, 'agent.maxBudgetUsd');
  range(c.collectors.process.intervalSec, 0.5, 3600, 'collectors.process.intervalSec');
  range(c.collectors.network.intervalSec, 1, 3600, 'collectors.network.intervalSec');
  range(c.collectors.files.intervalSec, 1, 3600, 'collectors.files.intervalSec');
  range(c.retentionDays, 1, 3650, 'retentionDays');
  if (c.digestHour !== null) range(c.digestHour, 0, 23, 'digestHour');
  if (c.inspection.hour !== null && !(Number.isInteger(c.inspection.hour) && c.inspection.hour >= 0 && c.inspection.hour <= 23)) throw new ConfigError('inspection.hour: must be a whole hour from 0 to 23, or null');
  range(c.inspection.maxBudgetUsd, 0.01, 100, 'inspection.maxBudgetUsd');
  if (c.inspection.notes.length > MAX_NOTES) throw new ConfigError(`inspection.notes: at most ${MAX_NOTES} characters`);
  for (const p of c.collectors.files.paths)
    if (typeof p !== 'string' || !p.startsWith('/')) throw new ConfigError('collectors.files.paths: must be absolute paths');
  c.channels.forEach((ch, i) => checkChannel(ch, `channels[${i}]`));
  return c;
}

const userDir = (env: string, fallback: string): string => join(process.env[env] || join(homedir(), fallback), 'hostdog');

export const exists = (path: string): boolean => {
  try {
    accessSync(path, constants.F_OK);
    return true;
  } catch {
    return false;
  }
};

export function configPath(explicit?: string): string {
  if (explicit) return explicit;
  if (process.env['HOSTDOG_CONFIG']) return process.env['HOSTDOG_CONFIG'];
  const user = join(userDir('XDG_CONFIG_HOME', '.config'), 'config.json');
  return exists(dirname(SYSTEM_CONFIG)) || !exists(user) ? SYSTEM_CONFIG : user;
}

export function statePath(): string {
  if (process.env['HOSTDOG_STATE']) return process.env['HOSTDOG_STATE'];
  // systemd sets STATE_DIRECTORY for the service.
  if (process.env['STATE_DIRECTORY']) return process.env['STATE_DIRECTORY'];
  return exists(SYSTEM_STATE) ? SYSTEM_STATE : userDir('XDG_STATE_HOME', '.local/state');
}

/** Returns undefined when the file does not exist. */
export function readConfig(path: string): Config | undefined {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw new ConfigError(`${path}: ${(e as Error).message}`);
  }
  try {
    return parseConfig(JSON.parse(text));
  } catch (e) {
    throw new ConfigError(`${path}: ${(e as Error).message}`);
  }
}
