import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { AgentConfig, Config } from '../config.ts';
import { INSPECTION_SCHEMA, inspectionInput, inspectionPrompt, validateInspection, type InspectionResult } from '../inspect/prompt.ts';
import type { Snapshot } from '../inspect/snapshot.ts';
import { redact } from '../redact.ts';
import type { Alert, Analysis, HostEvent, Lang } from '../types.ts';
import { clip } from '../util.ts';
import { invocation, type Task } from './backends.ts';
import { ANALYSIS_SCHEMA, systemPrompt, userPrompt, validateAnalysis } from './prompt.ts';
import { untrustedReason } from './trust.ts';

const MAX_OUTPUT = 1024 * 1024;
const SETPRIV = '/usr/bin/setpriv';

/** True when child processes would inherit capabilities from us. */
export function hasAmbientCaps(status = readFileSync('/proc/self/status', 'utf8')): boolean {
  const caps = /^CapAmb:\s*([0-9a-f]+)/m.exec(status)?.[1];
  return caps !== undefined && !/^0+$/.test(caps);
}

export interface AgentResult {
  analysis: Analysis;
  costUsd: number | undefined;
}

export interface Command {
  command: string;
  args: string[];
  cwd: string;
  env: Record<string, string>;
}

/** How to start the Agent program safely: never as root, never a replaceable file, and without our privileges. */
export function agentCommand(path: string, args: string[], stateDir: string, env: Record<string, string>): Command {
  if (process.getuid?.() === 0) throw new Error('refusing to run the Agent as root');
  const why = untrustedReason(path);
  if (why) throw new Error(`refusing to run the Agent: ${why}`);

  let command = path;
  if (hasAmbientCaps()) {
    // The service may read any file; the Agent must not inherit that.
    if (!existsSync(SETPRIV)) throw new Error('refusing to run the Agent: setpriv is missing, so its privileges cannot be dropped');
    args = ['--ambient-caps=-all', '--inh-caps=-all', '--no-new-privs', '--', command, ...args];
    command = SETPRIV;
  }

  // An empty working directory and a private home: no project files or personal settings to pick up.
  const home = join(stateDir, 'agent');
  const cwd = join(home, 'empty');
  mkdirSync(cwd, { recursive: true, mode: 0o700 });

  // Only what the Agent needs. Webhook secrets and our own environment stay here.
  return { command, args, cwd, env: { PATH: `${dirname(process.execPath)}:/usr/local/bin:/usr/bin:/bin`, HOME: home, LANG: 'C.UTF-8', ...env } };
}

/** Claude Code prefers these over a signed-in account, so they are left out when the account is wanted. */
const CREDENTIALS = ['ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN', 'CLAUDE_CODE_OAUTH_TOKEN'];

export function agentEnv(cfg: AgentConfig): Record<string, string> {
  if (cfg.backend !== 'claude' || cfg.auth !== 'account') return cfg.env;
  return Object.fromEntries(Object.entries(cfg.env).filter(([k]) => !CREDENTIALS.includes(k)));
}

async function ask(cfg: AgentConfig, stateDir: string, task: Task, input: string, timeoutSec: number, signal?: AbortSignal): Promise<{ result: unknown; costUsd: number | undefined }> {
  const inv = invocation(cfg, task);
  const c = agentCommand(cfg.path, inv.args, stateDir, { ...inv.env, ...agentEnv(cfg) });
  const { result, costUsd } = inv.parse(await run(c.command, c.args, { cwd: c.cwd, env: c.env, input, timeoutMs: timeoutSec * 1000, signal }));
  return { result, costUsd };
}

export async function analyse(cfg: AgentConfig, lang: Lang, stateDir: string, alert: Alert, related: HostEvent[]): Promise<AgentResult> {
  const task = { system: systemPrompt(lang), schema: ANALYSIS_SCHEMA, maxBudgetUsd: cfg.maxBudgetUsd };
  const { result, costUsd } = await ask(cfg, stateDir, task, userPrompt(alert, related), cfg.timeoutSec);
  return { analysis: validateAnalysis(result), costUsd };
}

export interface InspectOptions {
  signal?: AbortSignal;
}

/** Nobody waits for the daily inspection, and it has much more to read than a single alert. */
const INSPECT_SEC = 600;

/** Once a day a better judge costs little, and smaller models tend to call ordinary changes a break-in. */
const inspectionModel = (cfg: Config): string => cfg.inspection.model || (cfg.agent.backend === 'claude' ? 'sonnet' : cfg.agent.model);

export async function inspect(cfg: Config, stateDir: string, snapshot: Snapshot, o: InspectOptions = {}): Promise<{ result: InspectionResult; costUsd: number | undefined }> {
  const task = { system: inspectionPrompt(cfg.lang), schema: INSPECTION_SCHEMA, maxBudgetUsd: cfg.inspection.maxBudgetUsd };
  const { result, costUsd } = await ask({ ...cfg.agent, model: inspectionModel(cfg) }, stateDir, task, inspectionInput(snapshot, cfg.inspection.notes), Math.max(cfg.agent.timeoutSec, INSPECT_SEC), o.signal);
  return { result: validateInspection(result, snapshot), costUsd };
}

interface RunOptions {
  cwd: string;
  input: string;
  timeoutMs: number;
  env: Record<string, string>;
  signal?: AbortSignal | undefined;
}

export function run(command: string, args: string[], o: RunOptions): Promise<string> {
  return new Promise((resolve, reject) => {
    // Its own process group, so a timeout also ends anything the Agent started.
    const child = spawn(command, args, { cwd: o.cwd, env: o.env, stdio: ['pipe', 'pipe', 'pipe'], detached: true });
    const out: Buffer[] = [];
    let size = 0;
    let err = '';
    let failure: Error | undefined;
    const kill = (reason: string): void => {
      failure ??= new Error(reason);
      try {
        process.kill(-child.pid!, 'SIGKILL');
      } catch {
        // already gone
      }
    };
    const timer = setTimeout(() => kill(`timed out after ${o.timeoutMs / 1000}s`), o.timeoutMs);
    const stopped = (): void => kill('stopped');
    if (o.signal?.aborted) stopped();
    o.signal?.addEventListener('abort', stopped);
    child.stdout.on('data', (d: Buffer) => {
      size += d.length;
      if (size > MAX_OUTPUT) kill('too much output');
      else out.push(d);
    });
    child.stderr.on('data', (d: Buffer) => {
      err = (err + d.toString()).slice(-2000);
    });
    child.stdin.on('error', () => {}); // the process may exit before reading everything
    child.on('error', (e) => {
      clearTimeout(timer);
      reject(e);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      o.signal?.removeEventListener('abort', stopped);
      const stdout = Buffer.concat(out).toString('utf8');
      if (failure) reject(failure);
      // Claude Code explains failures as JSON on stdout, so hand that to the parser.
      else if (code === 0 || stdout.trimStart().startsWith('{')) resolve(stdout);
      else reject(new Error(`exited with ${code}: ${clip(redact(err.trim() || stdout.trim()), 300)}`));
    });
    child.stdin.end(o.input);
  });
}
