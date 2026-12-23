import { createHash } from 'node:crypto';
import { accessSync, constants, readFileSync } from 'node:fs';
import { delimiter, isAbsolute, join } from 'node:path';
import { untrustedReason } from '../agents/trust.ts';
import { ConfigError, parseConfig, type AgentConfig, type Backend, type ChannelConfig, type Config } from '../config.ts';

/** An Agent program found on this machine. The web page can only pick from these, never type a path. */
export interface Candidate {
  backend: Exclude<Backend, 'none'>;
  path: string;
  /** Why it cannot be used, if so. */
  problem: string | null;
}

export function findAgents(ownUid: number, path = process.env['PATH'] ?? ''): Candidate[] {
  const dirs = [...new Set(['/usr/local/bin', '/usr/bin', ...path.split(delimiter).filter((d) => isAbsolute(d))])];
  return (['claude', 'pi'] as const).flatMap((backend) =>
    dirs.flatMap((dir) => {
      const file = join(dir, backend);
      try {
        accessSync(file, constants.X_OK);
      } catch {
        return [];
      }
      return [{ backend, path: file, problem: untrustedReason(file, ownUid) ?? null }];
    }),
  );
}

/** Identifies a version of the file, so that a save never overwrites a change made elsewhere. */
export function revisionOf(path: string): string {
  try {
    return createHash('sha256').update(readFileSync(path)).digest('hex');
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return 'none';
    throw e;
  }
}

/** What the browser may see. Secrets are reported as present or absent, never returned. */
export function configView(cfg: Config) {
  return {
    lang: cfg.lang,
    minNotify: cfg.minNotify,
    digestHour: cfg.digestHour,
    inspection: cfg.inspection,
    disabledRules: cfg.rules.disable,
    agent: {
      backend: cfg.agent.backend,
      path: cfg.agent.path,
      model: cfg.agent.model,
      effort: cfg.agent.effort,
      auth: cfg.agent.auth,
      maxPerHour: cfg.agent.maxPerHour,
      maxBudgetUsd: cfg.agent.maxBudgetUsd,
      keyNames: Object.keys(cfg.agent.env).filter((k) => KEY_NAME.test(k)),
    },
    channels: cfg.channels.map((c, keep) => ({
      keep,
      type: c.type,
      site: c.url ? new URL(c.url).host : null,
      chatId: c.chatId ?? null,
      hasUrl: Boolean(c.url),
      hasSecret: Boolean(c.secret),
      hasToken: Boolean(c.token),
    })),
  };
}

/** Only API keys: other variables, such as NODE_OPTIONS or LD_PRELOAD, would let the page run code. */
const KEY_NAME = /^[A-Z][A-Z0-9_]{0,60}_API_KEY$/;

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function text(v: unknown, path: string, max = 4096): string {
  if (typeof v !== 'string' || v.length > max || /[\u0000-\u001f\u007f]/.test(v)) throw new ConfigError(`${path}: not a valid text value`);
  return v.trim();
}

/** Combines what the page sent with the stored secrets it was never shown. */
export function mergeChannel(raw: unknown, current: ChannelConfig[], path: string): ChannelConfig {
  if (!isObject(raw)) throw new ConfigError(`${path}: must be an object`);
  let old: ChannelConfig | undefined;
  if (raw['keep'] !== undefined && raw['keep'] !== null) {
    old = Number.isInteger(raw['keep']) ? current[raw['keep'] as number] : undefined;
    if (!old || old.type !== raw['type']) throw new ConfigError(`${path}: no such stored channel`);
  }
  const c = { ...old, type: raw['type'] } as ChannelConfig;
  for (const k of ['url', 'secret', 'token', 'chatId'] as const) {
    const v = raw[k] === undefined || raw[k] === null ? '' : text(raw[k], `${path}.${k}`);
    if (v) c[k] = v; // empty means unchanged
  }
  if (raw['dropSecret'] === true) delete c.secret;
  return c;
}

/** True for a program the page may use: one found on this machine, or the one already configured. */
export const allowedProgram = (cfg: Config, agents: Candidate[], backend: unknown, path: string): boolean =>
  (backend === cfg.agent.backend && path === cfg.agent.path) || agents.some((x) => x.backend === backend && x.path === path && x.problem === null);

/** Combines the Agent settings from the page with the stored ones. The caller still has to run parseConfig(). */
function mergeAgent(raw: unknown, cfg: Config, agents: Candidate[]): AgentConfig {
  if (!isObject(raw)) throw new ConfigError('agent: must be an object');
  const next = structuredClone(cfg.agent);
  Object.assign(next, { backend: raw['backend'], maxPerHour: raw['maxPerHour'], maxBudgetUsd: raw['maxBudgetUsd'] });
  if (raw['backend'] === 'none') return next;
  const path = text(raw['path'], 'agent.path');
  if (!allowedProgram(cfg, agents, raw['backend'], path)) throw new ConfigError('agent.path: choose one of the programs found on this server');
  next.path = path;
  next.model = text(raw['model'], 'agent.model', 200);
  // A page left open during an update from an older version does not send it.
  if (raw['effort'] !== undefined) next.effort = text(raw['effort'], 'agent.effort', 20);
  if (raw['backend'] === 'claude') next.auth = raw['auth'] as AgentConfig['auth'];
  const key = raw['key'];
  if (key !== undefined && key !== null) {
    const name = isObject(key) ? text(key['name'], 'agent.key.name', 80) : '';
    if (!KEY_NAME.test(name)) throw new ConfigError('agent.key.name: must look like PROVIDER_API_KEY');
    const value = text((key as Record<string, unknown>)['value'], 'agent.key.value');
    if (value) next.env[name] = value;
  }
  return next;
}

/** The Agent settings on the page as they would be saved, for trying them first. */
export const draftAgent = (cfg: Config, raw: unknown, agents: Candidate[]): AgentConfig =>
  parseConfig(JSON.parse(JSON.stringify({ ...cfg, agent: mergeAgent(raw, cfg, agents) }))).agent;

function mergeInspection(raw: unknown): Config['inspection'] {
  if (!isObject(raw)) throw new ConfigError('inspection: must be an object');
  const { hour, maxBudgetUsd, notes } = raw;
  // Line breaks are fine here, other control characters are not.
  if (typeof notes !== 'string' || /[\u0000-\u0009\u000b-\u001f\u007f]/.test(notes)) throw new ConfigError('inspection.notes: not a valid text value');
  // parseConfig() checks the numbers.
  return { hour: hour as number | null, model: text(raw['model'], 'inspection.model', 200), maxBudgetUsd: maxBudgetUsd as number, notes: notes.trim() };
}

/**
 * Applies an edit from the web page. Only the settings listed here can change, and the result goes
 * through the same checks as a file written by hand.
 */
export function applyEdit(cfg: Config, raw: unknown, agents: Candidate[]): Config {
  if (!isObject(raw) || !Array.isArray(raw['channels']) || !Array.isArray(raw['disabledRules']))
    throw new ConfigError('incomplete settings');
  if (raw['channels'].length > 20) throw new ConfigError('channels: at most 20');
  if (raw['disabledRules'].length > 1000) throw new ConfigError('disabledRules: too many');
  const next = structuredClone(cfg);
  Object.assign(next, { lang: raw['lang'], minNotify: raw['minNotify'], digestHour: raw['digestHour'] });
  next.rules.disable = [...new Set(raw['disabledRules'].map((r) => text(r, 'disabledRules', 200)))];
  next.channels = raw['channels'].map((c, i) => mergeChannel(c, cfg.channels, `channels[${i}]`));
  next.agent = mergeAgent(raw['agent'], cfg, agents);
  next.inspection = mergeInspection(raw['inspection']);
  return parseConfig(JSON.parse(JSON.stringify(next)));
}
