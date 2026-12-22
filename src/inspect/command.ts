import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { inspect } from '../agents/runner.ts';
import type { Config } from '../config.ts';
import { readStatus, running } from '../diagnose.ts';
import { alertMessage } from '../format.ts';
import { Store } from '../store.ts';
import type { Alert, Analysis } from '../types.ts';
import { cleanText } from '../util.ts';
import { progress, records, requestInspection, toAlert } from './inspector.ts';
import { look } from './snapshot.ts';

const T = {
  en: {
    asked: 'The running monitor is inspecting this machine. This usually takes less than a minute.',
    here: 'The monitor is not running, so this inspects with your own rights. Nothing is stored or sent to the alert channels.',
    stopped: 'the monitor stopped before the inspection finished', none: 'Nothing suspicious found.', found: (n: number) => `${n} findings:`,
    repeat: 'reported before, and still there', gaps: 'Could not be checked:',
  },
  zh: {
    asked: '正在由监控进程巡检这台机器，通常不到一分钟。',
    here: '监控没有在运行，将以你当前的权限巡检。结果不会保存，也不会发到告警渠道。',
    stopped: '巡检完成前监控已停止', none: '没有发现可疑迹象。', found: (n: number) => `发现 ${n} 项：`,
    repeat: '之前已告警，仍然存在', gaps: '没能检查到的内容：',
  },
};

interface Outcome {
  summary: string;
  findings: Array<{ alert: Alert; analysis: Analysis | undefined; repeat: boolean }>;
  gaps: string[];
}

/** "hostdog inspect": uses the running monitor, which may see more than the person asking. */
export async function inspectNow(cfg: Config, stateDir: string, json: boolean): Promise<number> {
  const t = T[cfg.lang];
  const up = running(readStatus());
  process.stderr.write(`${up ? t.asked : t.here}\n`);
  const o = up ? await viaMonitor(stateDir, t.stopped) : await directly(cfg, stateDir);
  if (json) {
    console.log(JSON.stringify(o, null, 2));
    return 0;
  }
  console.log(`\n${cleanText(o.summary)}\n\n${o.findings.length ? t.found(o.findings.length) : t.none}`);
  for (const { alert, analysis, repeat } of o.findings) {
    const m = alertMessage(alert, cfg.host, cfg.lang, { analysis });
    console.log(`\n${m.title}${repeat ? ` (${t.repeat})` : ''}\n${m.text}`);
  }
  if (o.gaps.length) console.log(`\n${t.gaps}\n${o.gaps.map((g) => `  ! ${g}`).join('\n')}`);
  return 0;
}

async function viaMonitor(stateDir: string, stopped: string): Promise<Outcome> {
  const store = new Store(stateDir);
  try {
    // One may be under way already: its result is just as good.
    const since = progress(store).running ?? Date.now();
    if (!progress(store).running) requestInspection(store, since);
    for (;;) {
      await new Promise((r) => setTimeout(r, 1000));
      const record = records(store)[0];
      if (record && record.ts >= since) {
        if (record.error !== null) throw new Error(record.error);
        const alerts = store.alertsSince(0);
        return {
          summary: record.summary,
          gaps: record.gaps,
          findings: record.findings.flatMap((f) => alerts.filter((a) => a.alert.id === f.alertId).map((a) => ({ alert: a.alert, analysis: a.analysis, repeat: f.repeat }))),
        };
      }
      if (!running(readStatus())) throw new Error(stopped);
    }
  } finally {
    store.close();
  }
}

async function directly(cfg: Config, stateDir: string): Promise<Outcome> {
  const store = existsSync(join(stateDir, 'hostdog.db')) ? new Store(stateDir, true) : new Store(':memory:');
  try {
    const { snapshot } = await look(store);
    const { result } = await inspect(cfg, stateDir, snapshot);
    return { summary: result.summary, gaps: snapshot.gaps, findings: result.findings.map((f) => ({ ...toAlert(f, snapshot, cfg.lang, snapshot.ts), repeat: false })) };
  } finally {
    store.close();
  }
}
