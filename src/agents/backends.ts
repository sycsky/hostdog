import type { AgentConfig } from '../config.ts';
import { extractJson } from './prompt.ts';

/** What the Agent is asked to do. The data itself goes in on stdin. */
export interface Task {
  system: string;
  schema: object;
  maxBudgetUsd: number;
}

export interface Invocation {
  args: string[];
  /** Fixed settings for this backend, such as "no telemetry". User settings in agent.env win. */
  env: Record<string, string>;
  parse: (stdout: string) => { result: unknown; costUsd?: number };
}

/**
 * How to call each backend with every tool switched off. The evidence goes in on stdin: command-line
 * arguments are visible to every local user.
 */
export function invocation(cfg: AgentConfig, task: Task): Invocation {
  switch (cfg.backend) {
    case 'claude':
      return {
        args: [
          '--print',
          '--restricted',
          '--tools', '',
          '--strict-mcp-config',
          '--disable-slash-commands',
          '--no-session-persistence',
          '--output-format', 'json',
          '--json-schema', JSON.stringify(task.schema),
          '--max-budget-usd', String(task.maxBudgetUsd),
          '--system-prompt', task.system,
          '--model', cfg.model || 'haiku',
          ...(cfg.effort ? ['--effort', cfg.effort] : []),
        ],
        env: { CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1', DISABLE_AUTOUPDATER: '1' },
        parse: (stdout) => {
          const o = JSON.parse(stdout) as Record<string, unknown>;
          if (o['is_error'] || o['subtype'] !== 'success')
            throw new Error(`Claude Code: ${String(o['result'] ?? (o['errors'] as unknown[] | undefined)?.join('; ') ?? o['subtype']).slice(0, 300)}`);
          const result = o['structured_output'] ?? extractJson(String(o['result'] ?? ''));
          return typeof o['total_cost_usd'] === 'number' ? { result, costUsd: o['total_cost_usd'] } : { result };
        },
      };
    case 'pi':
      return {
        args: [
          '--print',
          '--no-tools',
          '--no-session',
          '--no-extensions',
          '--no-skills',
          '--no-prompt-templates',
          '--no-context-files',
          '--no-approve',
          '--system-prompt', task.system,
          ...(cfg.model ? ['--model', cfg.model] : []),
          ...(cfg.effort ? ['--thinking', cfg.effort] : []),
        ],
        env: { PI_OFFLINE: '1' },
        parse: (stdout) => ({ result: extractJson(stdout) }),
      };
    case 'none':
      throw new Error('no Agent is configured');
  }
}
