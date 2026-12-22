import type { Fields, HostEvent } from './types.ts';

const MASK = '[REDACTED]';

const PATTERNS: Array<[RegExp, string]> = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, MASK],
  [/\b(authorization\s*[:=]\s*["']?(?:bearer|basic|token)\s+)[^\s"']+/gi, `$1${MASK}`],
  [/\b(bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, `$1${MASK}`],
  // user:password@host in URLs
  [/([a-z][a-z0-9+.-]*:\/\/[^\s/:@]*:)[^\s/@]+@/gi, `$1${MASK}@`],
  // key=value, key: value and --key value, with the secret word anywhere in the key
  [
    /((?:[\w-]*(?:password|passwd|passphrase|secret|token(?!s)|api[_-]?key|access[_-]?key|private[_-]?key|credential)[\w-]*)["']?\s*[=:]\s*)(?:"[^"]*"|'[^']*'|[^\s"',;&]+)/gi,
    `$1${MASK}`,
  ],
  [
    /(--?[\w-]*(?:password|passwd|passphrase|secret|token(?!s)|api-?key|access-?key|credential)[\w-]*\s+)(?:"[^"]*"|'[^']*'|[^\s"']+)/gi,
    `$1${MASK}`,
  ],
  // mysql -pSECRET, sshpass -p SECRET, curl -u user:SECRET
  [/\b((?:mysql|mysqldump|mysqladmin|mariadb)\b[^\n|;]*?\s-p)[^\s]+/gi, `$1${MASK}`],
  [/\b(sshpass\s+-p\s*)\S+/gi, `$1${MASK}`],
  [/(\s(?:-u|--user)[\s=]*[^\s:]+:)[^\s]+/g, `$1${MASK}`],
  // Well-known token formats
  [/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, MASK],
  [/\bsk-[A-Za-z0-9_-]{16,}/g, MASK],
  [/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,})/g, MASK],
  [/\bxox[abposr]-[A-Za-z0-9-]{10,}/g, MASK],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g, MASK],
];

/** Best effort: masks common secret shapes. It cannot recognise every secret. */
export function redact(text: string): string {
  let out = text;
  for (const [re, replacement] of PATTERNS) out = out.replace(re, replacement);
  return out;
}

export function redactEvent(ev: HostEvent): HostEvent {
  const fields: Fields = {};
  for (const [k, v] of Object.entries(ev.fields)) fields[k] = typeof v === 'string' ? redact(v) : v;
  return { ts: ev.ts, type: ev.type, fields };
}
