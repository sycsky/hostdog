import { spawnSync } from 'node:child_process';
import { existsSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { readAccount } from './agents/account.ts';
import { analyse } from './agents/runner.ts';
import { untrustedReason } from './agents/trust.ts';
import { BUILTIN_RULES, readConfig, statePath, type Config } from './config.ts';
import { alertMessage, formatTime, safeLine } from './format.ts';
import { records, type InspectionRecord } from './inspect/inspector.ts';
import { PAGE_UNIT, PAGE_UNIT_PATH, UNIT_PATH } from './install.ts';
import { send } from './notify/channels.ts';
import { loadRules } from './rules.ts';
import { Store } from './store.ts';
import type { Alert, CollectorStatus } from './types.ts';
import { pageAddress, readPage } from './ui/page.ts';
import { errorText } from './util.ts';

interface Status {
  beat?: number;
  stopped?: number;
  pid?: number;
  collectors?: CollectorStatus[];
  outbox?: number;
}

const STALE_MS = 90_000;

export function readStatus(): Status | undefined {
  if (!existsSync(join(statePath(), 'hostdog.db'))) return undefined;
  const store = new Store(statePath(), true);
  try {
    return JSON.parse(store.getKv('status') ?? '{}') as Status;
  } finally {
    store.close();
  }
}

export const running = (s: Status | undefined): boolean => s?.beat !== undefined && Date.now() - s.beat < STALE_MS;

function lastInspection(): InspectionRecord | undefined {
  if (!existsSync(join(statePath(), 'hostdog.db'))) return undefined;
  const store = new Store(statePath(), true);
  try {
    return records(store)[0];
  } finally {
    store.close();
  }
}

const describeInspection = (r: InspectionRecord): string =>
  `inspection ${formatTime(r.ts)}: ${r.error !== null ? `did not finish: ${safeLine(r.error, 200)}` : r.findings.length ? `${r.findings.length} finding(s), see "hostdog alerts"` : 'nothing found'}`;

export function status(json: boolean): number {
  const s = readStatus();
  const up = running(s);
  const inspection = lastInspection();
  if (json) {
    console.log(JSON.stringify({ running: up, ...s, inspection: inspection ?? null }, null, 2));
    return up ? 0 : 3;
  }
  if (!up) {
    const last = s?.stopped ?? s?.beat;
    console.log(`✗ not running${last ? ` (last seen ${formatTime(last)})` : ''}`);
    return 3;
  }
  console.log(`✓ running (pid ${s!.pid}, checked in ${Math.round((Date.now() - s!.beat!) / 1000)}s ago)`);
  for (const c of s!.collectors ?? []) console.log(`  ${c.state === 'ok' ? '✓' : '!'} ${c.name}: ${c.state} - ${c.detail}`);
  if (inspection) console.log(`  ${inspection.error === null ? '✓' : '!'} ${describeInspection(inspection)}`);
  if (s!.outbox) console.log(`  ! ${s!.outbox} messages waiting to be delivered`);
  return 0;
}

export async function doctor(configFile: string): Promise<number> {
  let problems = 0;
  const report = (ok: boolean, text: string): void => {
    if (!ok) problems++;
    console.log(`${ok ? '✓' : '✗'} ${text}`);
  };

  let cfg: Config | undefined;
  try {
    cfg = readConfig(configFile);
    report(cfg !== undefined, cfg ? `configuration ${configFile}` : `no configuration at ${configFile}: run "hostdog setup"`);
  } catch (e) {
    report(false, errorText(e));
  }
  if (cfg) {
    const mode = statSync(configFile).mode & 0o777;
    report((mode & 0o007) === 0, `configuration permissions ${mode.toString(8)}${mode & 0o007 ? ': it holds secrets, use chmod 640' : ''}`);
    report(cfg.channels.length > 0, cfg.channels.length ? `alert channels: ${cfg.channels.map((c) => c.type).join(', ')}` : 'no alert channel: alerts only reach the journal');
    try {
      report(true, `${loadRules(BUILTIN_RULES, cfg.rules.dir, cfg.rules.disable).length} rules loaded`);
    } catch (e) {
      report(false, `rules: ${errorText(e)}`);
    }
    if (cfg.agent.backend === 'none') console.log('- Agent: off');
    else {
      const why = untrustedReason(cfg.agent.path);
      report(!why, `Agent: ${cfg.agent.backend} at ${cfg.agent.path}${why ? ` cannot be used: ${why}` : ''}`);
      if (!why) {
        const v = spawnSync(cfg.agent.path, ['--version'], { encoding: 'utf8', timeout: 20_000 });
        report(v.status === 0, v.status === 0 ? `Agent version ${v.stdout.trim().split('\n')[0]}` : `Agent does not start: ${(v.stderr || v.error?.message || '').trim().slice(0, 200)}`);
        if (v.status === 0 && cfg.agent.backend === 'claude' && cfg.agent.auth === 'account' && process.getuid?.() !== 0) {
          const a = await readAccount(cfg.agent.path, statePath());
          report(a?.signedIn === true, a?.signedIn ? `Claude account: signed in${a.plan ? ` (${a.plan})` : ''}` : 'Claude account: not signed in, run "hostdog login"');
        }
      }
    }
  }
  if (cfg && cfg.agent.backend !== 'none') {
    const last = lastInspection();
    if (cfg.inspection.hour === null) console.log('- daily inspection: off');
    else if (!last) console.log(`- daily inspection: at ${cfg.inspection.hour}:00, has not run yet`);
    else report(last.error === null, `daily ${describeInspection(last)}`);
  }
  if (existsSync(UNIT_PATH)) {
    const active = spawnSync('systemctl', ['is-active', 'hostdog.service'], { encoding: 'utf8' }).stdout.trim();
    report(active === 'active', `hostdog.service is ${active}`);
  } else console.log('- hostdog.service is not installed');
  if (existsSync(PAGE_UNIT_PATH)) {
    const active = spawnSync('systemctl', ['is-active', PAGE_UNIT], { encoding: 'utf8' }).stdout.trim();
    try {
      const page = readPage();
      report(active === 'active' && page !== undefined, `web page: ${active}${page ? `, ${pageAddress(page)}` : ''}`);
      if (page) report(page.password !== null, page.password ? 'web page: password is set' : 'web page: no password chosen yet, open the link from "hostdog ui enable" or run "hostdog ui password"');
    } catch (e) {
      report(false, `web page: ${errorText(e)}`);
    }
  }

  const s = readStatus();
  if (running(s)) for (const c of s!.collectors ?? []) report(c.state === 'ok', `${c.name}: ${c.detail}`);
  else report(false, 'hostdog is not running, so detection coverage is unknown');
  console.log(problems ? `\n${problems} problem(s) found` : '\nNo problems found');
  return problems ? 1 : 0;
}

/** A made-up intrusion, clearly labelled as a test. The addresses are reserved for documentation. */
export function sampleAlert(): Alert {
  return {
    id: 'test0000',
    ts: Date.now(),
    ruleId: 'test',
    severity: 'high',
    title: { en: '[TEST] Simulated intrusion, no action needed', zh: '【测试】模拟入侵，无需处理' },
    event: {
      ts: Date.now(),
      type: 'ssh.accepted',
      fields: { user: 'root', ip: '203.0.113.7', method: 'password', failuresBefore: 57, note: 'simulated by "hostdog test"' },
    },
    count: 1,
    suppressed: 0,
  };
}

export async function test(cfg: Config): Promise<number> {
  let failed = 0;
  const alert = sampleAlert();
  if (cfg.channels.length === 0) {
    console.log('✗ no alert channel is configured');
    failed++;
  }
  for (const c of cfg.channels) {
    try {
      await send(c, alertMessage(alert, cfg.host, cfg.lang));
      console.log(`✓ ${c.type}: delivered`);
    } catch (e) {
      failed++;
      console.log(`✗ ${errorText(e)}`);
    }
  }
  if (cfg.agent.backend === 'none') console.log('- Agent: off');
  else {
    try {
      const { analysis, costUsd } = await analyse(cfg.agent, cfg.lang, statePath(), alert, []);
      console.log(`✓ Agent: ${analysis.verdict} ${Math.round(analysis.confidence * 100)}%${costUsd === undefined ? '' : ` ($${costUsd.toFixed(4)})`}\n  ${analysis.summary}`);
    } catch (e) {
      failed++;
      console.log(`✗ Agent: ${errorText(e)}`);
    }
  }
  return failed ? 1 : 0;
}
