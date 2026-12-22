import { accessSync, constants } from 'node:fs';
import { delimiter, isAbsolute, join } from 'node:path';
import { untrustedReason } from './agents/trust.ts';
import { checkChannel, defaultConfig, parseConfig, type ChannelConfig, type ChannelType, type Config } from './config.ts';
import type { Prompter } from './prompter.ts';
import type { Lang } from './types.ts';
import { errorText } from './util.ts';

export function which(name: string, path = process.env['PATH'] ?? ''): string | undefined {
  // System directories first: a copy there is far more likely to be safe to run from a service.
  for (const dir of ['/usr/local/bin', '/usr/bin', ...path.split(delimiter)]) {
    if (!isAbsolute(dir)) continue;
    try {
      accessSync(join(dir, name), constants.X_OK);
      return join(dir, name);
    } catch {
      // keep looking
    }
  }
  return undefined;
}

const T = {
  en: {
    agent: 'Let an AI Agent triage alerts? (rules and alerts work without one)',
    none: 'No Agent',
    claude: 'Claude Code (your own Claude subscription or API key)',
    pi: 'Pi (many providers, including local models)',
    consent:
      'For each analysed alert, the rule, the matching event and up to 20 related events (command lines, usernames, IP addresses, changed lines of system files) are sent to the model provider. The daily inspection sends an overview of the machine: logins and sudo commands, accounts, public key fingerprints, scheduled jobs and services, processes, connections, and names of recently changed files. Common secret formats are masked first, but masking cannot catch everything.',
    agree: 'Send this data?',
    path: 'Path of the executable',
    notFound: (n: string) => `${n} was not found. Install it system-wide first: sudo npm install -g ${n === 'pi' ? '@earendil-works/pi-coding-agent' : '@anthropic-ai/claude-code'}`,
    untrusted: (why: string) => `The service will refuse to run this copy because other users could replace it: ${why}. Install the Agent as root in a system directory.`,
    model: 'Model (empty = default)',
    piModel: 'Model, as provider/id',
    auth: 'How should Claude Code sign in?',
    account: 'Claude subscription or Console account (sign in with a link after installing)',
    apiKey: 'API key',
    key: 'API key (hidden; empty = add it later under agent.env)',
    keyName: 'Environment variable that holds the API key (empty = no key, for local models)',
    hour: 'Hour of the daily AI inspection of this machine, 0-23 in server time (off = none)',
    channel: 'Where should alerts go?',
    done: 'Done',
    names: { feishu: 'Feishu', dingtalk: 'DingTalk', wecom: 'WeCom', telegram: 'Telegram', slack: 'Slack', webhook: 'Other webhook (JSON)' },
    url: 'Webhook URL (hidden)',
    secret: 'Signing secret (hidden; empty = none)',
    token: 'Bot token (hidden)',
    chat: 'Chat ID',
    bad: 'Not accepted',
    noChannel: 'No channel: alerts will only be written to the system journal.',
  },
  zh: {
    agent: '是否让 AI Agent 研判告警？（不启用也能正常检测和告警）',
    none: '不使用 Agent',
    claude: 'Claude Code（使用你自己的 Claude 订阅账号或 API Key）',
    pi: 'Pi（支持多家模型，包括本地模型）',
    consent:
      '每次研判会把规则、触发事件和最多 20 条相关事件（命令行、用户名、IP 地址、系统文件的变更行）发给模型服务商。每日巡检会发送整台机器的概况：登录和 sudo 命令、账号、公钥指纹、计划任务和服务、进程、网络连接、近期改动的文件名。常见格式的密钥会先打码，但无法保证全部识别。',
    agree: '同意发送这些数据？',
    path: '可执行文件路径',
    notFound: (n: string) => `未找到 ${n}。请先安装到系统目录：sudo npm install -g ${n === 'pi' ? '@earendil-works/pi-coding-agent' : '@anthropic-ai/claude-code'}`,
    untrusted: (why: string) => `服务会拒绝运行这个文件，因为其他用户可以替换它：${why}。请以 root 身份把 Agent 安装到系统目录。`,
    model: '模型（留空用默认）',
    piModel: '模型，格式为 provider/id',
    auth: 'Claude Code 用什么登录？',
    account: 'Claude 订阅账号或 Console 账号（安装后打开链接登录）',
    apiKey: 'API Key',
    key: 'API Key（输入不显示；留空则稍后在 agent.env 中填写）',
    keyName: '保存 API Key 的环境变量名（留空表示不需要，例如本地模型）',
    hour: '每天几点让 AI 巡检这台机器？0-23，按服务器时间（off 表示不巡检）',
    channel: '告警发到哪里？',
    done: '完成',
    names: { feishu: '飞书', dingtalk: '钉钉', wecom: '企业微信', telegram: 'Telegram', slack: 'Slack', webhook: '其他 Webhook（JSON）' },
    url: 'Webhook 地址（输入不显示）',
    secret: '签名密钥（输入不显示；留空表示无）',
    token: 'Bot Token（输入不显示）',
    chat: 'Chat ID',
    bad: '未通过校验',
    noChannel: '未配置渠道：告警只会写入系统日志。',
  },
} as const;

async function askAgent(p: Prompter, cfg: Config): Promise<void> {
  const t = T[cfg.lang];
  const backend = (['none', 'claude', 'pi'] as const)[await p.choose(t.agent, [t.none, t.claude, t.pi])]!;
  if (backend === 'none') return;
  console.log(`\n${t.consent}`);
  if (!(await p.yes(t.agree, false))) return;
  const found = which(backend);
  if (!found) console.log(t.notFound(backend));
  const path = await p.ask(t.path, found ?? `/usr/local/bin/${backend}`);
  const why = untrustedReason(path, 0);
  if (why) console.log(`⚠️  ${t.untrusted(why)}`);
  cfg.agent.backend = backend;
  cfg.agent.path = path;
  cfg.agent.model = await p.ask(backend === 'pi' ? t.piModel : t.model, backend === 'claude' ? 'haiku' : '');
  for (;;) {
    const hour = await p.ask(t.hour, String(cfg.inspection.hour));
    if (/^(?:off|(?:[01]?\d|2[0-3]))$/i.test(hour)) {
      cfg.inspection.hour = /off/i.test(hour) ? null : Number(hour);
      break;
    }
    console.log(t.bad);
  }
  if (backend === 'claude') cfg.agent.auth = (['account', 'apiKey'] as const)[await p.choose(t.auth, [t.account, t.apiKey])]!;
  if (cfg.agent.auth === 'account') return;
  const name = backend === 'claude' ? 'ANTHROPIC_API_KEY' : await p.ask(t.keyName);
  const key = name ? await p.secret(t.key) : '';
  if (key) cfg.agent.env[name] = key;
}

async function askChannel(p: Prompter, type: ChannelType, lang: Lang): Promise<ChannelConfig> {
  const t = T[lang];
  const c: ChannelConfig = { type };
  if (type === 'telegram') {
    c.token = await p.secret(t.token);
    c.chatId = await p.ask(t.chat);
    return c;
  }
  c.url = await p.secret(t.url);
  if (type === 'feishu' || type === 'dingtalk' || type === 'webhook') {
    const secret = await p.secret(t.secret);
    if (secret) c.secret = secret;
  }
  return c;
}

export async function wizard(p: Prompter): Promise<Config> {
  const cfg = defaultConfig();
  cfg.lang = (['en', 'zh'] as const)[await p.choose('Language / 语言', ['English', '中文'], cfg.lang === 'zh' ? 1 : 0)]!;
  await askAgent(p, cfg);
  const t = T[cfg.lang];
  const types = Object.keys(t.names) as ChannelType[];
  for (;;) {
    const picked = await p.choose(t.channel, [...types.map((x) => t.names[x]), t.done], cfg.channels.length ? types.length : 0);
    if (picked === types.length) break;
    const c = await askChannel(p, types[picked]!, cfg.lang);
    try {
      checkChannel(c, 'channel');
      cfg.channels.push(c);
      console.log(`✓ ${t.names[c.type]}`);
    } catch (e) {
      console.log(`${t.bad}: ${errorText(e)}`);
    }
  }
  if (cfg.channels.length === 0) console.log(`⚠️  ${t.noChannel}`);
  return parseConfig(JSON.parse(JSON.stringify(cfg)));
}

/** The configuration with secrets hidden, for showing on screen. */
export function maskConfig(cfg: Config): unknown {
  const c = structuredClone(cfg);
  for (const k of Object.keys(c.agent.env)) c.agent.env[k] = '***';
  for (const ch of c.channels) {
    if (ch.url) ch.url = `${new URL(ch.url).origin}/***`;
    if (ch.secret) ch.secret = '***';
    if (ch.token) ch.token = '***';
  }
  return c;
}
