import type { Alert, Analysis, FieldValue, Lang, Severity } from './types.ts';
import { cleanText, clip, defang } from './util.ts';

export interface Message {
  severity: Severity;
  title: string;
  text: string;
  /** Machine-readable copy, used by the generic webhook only. */
  data?: unknown;
}

const ICON: Record<Severity, string> = { info: 'ℹ️', low: '🔵', medium: '🟡', high: '🟠', critical: '🔴' };
const LEVEL: Record<Lang, Record<Severity, string>> = {
  en: { info: 'INFO', low: 'LOW', medium: 'MEDIUM', high: 'HIGH', critical: 'CRITICAL' },
  zh: { info: '信息', low: '低', medium: '中', high: '高', critical: '严重' },
};
const VERDICT: Record<Lang, Record<Analysis['verdict'], string>> = {
  en: { benign: 'probably benign', suspicious: 'suspicious', malicious: 'malicious' },
  zh: { benign: '可能是正常行为', suspicious: '可疑', malicious: '恶意' },
};

const T = {
  en: {
    host: 'Host', time: 'Time', rule: 'Rule', matched: 'Matched', also: 'Also matched', details: 'Details', advice: 'Advice', id: 'ID',
    count: (n: number) => `Matching events: ${n}`,
    hidden: (n: number) => `${n} repeats were hidden since the last alert`,
    analysis: 'Agent analysis', verdict: 'Verdict', confidence: 'confidence', chain: 'Attack chain',
    actions: 'Suggested steps (AI-generated, verify before running)',
    noAnalysis: (why: string) => `Agent analysis unavailable: ${why}`,
    limited: (n: number, min: number) => `${n} more alerts were not sent in the last ${min} minutes because of rate limiting. Run "hostdog alerts" to see them.`,
    limitedTitle: 'Alerts were rate limited',
    update: (now: string, next: string) => `hostdog ${next} is available (this is ${now}): update in "hostdog ui" or run "hostdog upgrade"`,
    digestTitle: 'Daily digest', digestNone: 'No alerts in the last 24 hours.',
    digest: (n: number) => `${n} alerts in the last 24 hours`,
    archived: 'Archived by the Agent as benign (please skim)', coverage: 'Detection coverage',
    startTitle: 'hostdog started',
    inspection: 'Daily inspection', inspectionNone: 'did not run in the last 24 hours', inspectionFound: (n: number) => (n === 0 ? 'nothing found.' : `${n} findings.`), reason: 'Reason',
    inspectionFailedTitle: 'The daily inspection did not finish', inspectionFailedText: 'Tried 3 times today. This does not mean that the server is clean. Rules and alerts keep working. Run "hostdog doctor" for the cause.',
  },
  zh: {
    host: '主机', time: '时间', rule: '规则', matched: '命中内容', also: '同时命中', details: '详情', advice: '建议', id: '编号',
    count: (n: number) => `匹配事件数：${n}`,
    hidden: (n: number) => `上次告警以来，已合并 ${n} 条重复告警`,
    analysis: 'Agent 研判', verdict: '结论', confidence: '置信度', chain: '攻击链',
    actions: '建议步骤（由 AI 生成，执行前请核实）',
    noAnalysis: (why: string) => `Agent 研判不可用：${why}`,
    limited: (n: number, min: number) => `最近 ${min} 分钟另有 ${n} 条告警因限流未发送，请运行 hostdog alerts 查看。`,
    limitedTitle: '部分告警被限流',
    update: (now: string, next: string) => `hostdog 有新版本 ${next}（当前 ${now}）：在 hostdog ui 中点击更新，或运行 hostdog upgrade`,
    digestTitle: '每日摘要', digestNone: '过去 24 小时没有告警。',
    digest: (n: number) => `过去 24 小时共 ${n} 条告警`,
    archived: '被 Agent 判为正常而归档（请快速过目）', coverage: '检测覆盖情况',
    startTitle: 'hostdog 已启动',
    inspection: '每日巡检', inspectionNone: '过去 24 小时没有运行', inspectionFound: (n: number) => (n === 0 ? '没有发现异常。' : `发现 ${n} 项。`), reason: '原因',
    inspectionFailedTitle: '每日巡检没有完成', inspectionFailedText: '今天已尝试 3 次。这不代表服务器没有问题。实时检测和告警不受影响。请运行 hostdog doctor 查看原因。',
  },
} as const;

export const strings = (lang: Lang) => T[lang];

/** Untrusted text on one line: no forged lines, no clickable links, bounded length. */
export const safeLine = (v: FieldValue, max = 500): string => clip(defang(cleanText(String(v)).replace(/\s*\n\s*/g, ' ⏎ ')), max);
const safeBlock = (v: string, max: number): string => clip(defang(cleanText(v)), max).trim();

export function formatTime(ts: number): string {
  const d = new Date(ts);
  const p = (n: number): string => String(n).padStart(2, '0');
  const off = -d.getTimezoneOffset();
  const zone = `${off < 0 ? '-' : '+'}${p(Math.floor(Math.abs(off) / 60))}:${p(Math.abs(off) % 60)}`;
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())} ${zone}`;
}

function analysisLines(a: Analysis, lang: Lang): string[] {
  const t = T[lang];
  const out = [`${t.verdict}: ${VERDICT[lang][a.verdict]} (${t.confidence} ${Math.round(a.confidence * 100)}%)`, safeBlock(a.summary, 1200)];
  if (a.attackChain) out.push(`${t.chain}: ${safeBlock(a.attackChain, 800)}`);
  if (a.actions.length) out.push(`${t.actions}:`, ...a.actions.map((x, i) => `${i + 1}. ${safeLine(x, 400)}`));
  return out;
}

export function alertMessage(
  a: Alert,
  host: string,
  lang: Lang,
  extra: { analysis?: Analysis | undefined; analysisError?: string | undefined; severity?: Severity } = {},
): Message {
  const t = T[lang];
  const severity = extra.severity ?? a.severity;
  const lines = [
    `${t.host}: ${host}`,
    `${t.time}: ${formatTime(a.ts)}`,
    `${t.rule}: ${a.ruleId}${a.mitre ? ` (ATT&CK ${a.mitre})` : ''}`,
    `${t.details}:`,
    ...Object.entries(a.event.fields).map(([k, v]) => `  ${k}: ${safeLine(v)}`),
  ];
  if (a.matched) lines.push(`${t.matched}: ${safeLine(a.matched)}`);
  if (a.also) lines.push(`${t.also}: ${a.also.join(', ')}`);
  if (a.count > 1) lines.push(t.count(a.count));
  if (a.suppressed) lines.push(t.hidden(a.suppressed));
  if (a.advice) lines.push(`${t.advice}: ${a.advice[lang]}`);
  if (extra.analysis) lines.push('', `🔎 ${t.analysis}`, ...analysisLines(extra.analysis, lang));
  if (extra.analysisError) lines.push(t.noAnalysis(safeLine(extra.analysisError, 200)));
  lines.push(`${t.id}: ${a.id}`);
  return {
    severity,
    title: `${ICON[severity]} [${LEVEL[lang][severity]}] ${a.title[lang]}`,
    text: lines.join('\n'),
    data: { kind: 'alert', alert: a, analysis: extra.analysis },
  };
}

export function followUpMessage(a: Alert, analysis: Analysis, host: string, lang: Lang): Message {
  const t = T[lang];
  return {
    severity: a.severity,
    title: `🔎 ${t.analysis}: ${a.title[lang]}`,
    text: [`${t.host}: ${host}`, ...analysisLines(analysis, lang), `${t.id}: ${a.id}`].join('\n'),
    data: { kind: 'analysis', alertId: a.id, analysis },
  };
}

export const levelName = (s: Severity, lang: Lang): string => LEVEL[lang][s];
