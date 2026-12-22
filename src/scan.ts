import { FileCollector, type FileState } from './collectors/files.ts';
import { JournalCollector } from './collectors/journal.ts';
import { NetworkCollector } from './collectors/network.ts';
import { ProcessCollector } from './collectors/process.ts';
import { BUILTIN_RULES, type Config } from './config.ts';
import { Engine } from './engine.ts';
import { alertMessage } from './format.ts';
import { redactEvent } from './redact.ts';
import { loadRules } from './rules.ts';
import { rank } from './types.ts';
import type { Alert, Collector } from './types.ts';

/** One pass over the current state and the last 24 hours of logs. Stores and sends nothing. */
export async function scan(cfg: Config, json: boolean): Promise<number> {
  const engine = new Engine(loadRules(BUILTIN_RULES, cfg.rules.dir, cfg.rules.disable), new Map<string, number>());
  const nothing = { ready: () => false, finish: () => {} };
  const files = new FileCollector(1, cfg.collectors.files.paths, { ...nothing, all: (): FileState[] => [], put: () => {}, remove: () => {} });
  const collectors: Collector[] = [
    new JournalCollector(),
    new ProcessCollector(1),
    new NetworkCollector(1, { ...nothing, has: () => false, add: () => {} }),
    files,
  ];
  const alerts: Alert[] = [];
  for (const c of collectors) {
    await c.once((ev) => {
      for (const a of engine.process(ev)) alerts.push(engine.explain(a, redactEvent(ev)));
    });
  }
  alerts.sort((a, b) => rank(b.severity) - rank(a.severity) || a.ts - b.ts);
  const coverage = collectors.map((c) => c.status());
  if (json) {
    console.log(JSON.stringify({ alerts, coverage }, null, 2));
    return 0;
  }
  const zh = cfg.lang === 'zh';
  for (const a of alerts) {
    const m = alertMessage(a, cfg.host, cfg.lang);
    console.log(`${m.title}\n${m.text}\n`);
  }
  console.log(zh ? `发现 ${alerts.length} 项。检测覆盖：` : `${alerts.length} findings. Coverage:`);
  for (const s of coverage) console.log(`  ${s.state === 'ok' ? '✓' : '!'} ${s.name}: ${s.detail}`);
  if (coverage.some((s) => s.state !== 'ok'))
    console.log(zh ? '部分内容需要更高权限才能检查；安装为服务（hostdog setup）后会完整覆盖。' : 'Some checks need more rights. The installed service (hostdog setup) has them.');
  return 0;
}
