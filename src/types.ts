export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];
export type Lang = 'en' | 'zh';
export type Localized = Record<Lang, string>;
export type FieldValue = string | number | boolean;
export type Fields = Record<string, FieldValue>;

/** One observation made by a collector. Field values are untrusted: attackers can influence most of them. */
export interface HostEvent {
  ts: number;
  type: string;
  fields: Fields;
}

export interface Alert {
  id: string;
  ts: number;
  ruleId: string;
  severity: Severity;
  title: Localized;
  advice?: Localized;
  mitre?: string;
  event: HostEvent;
  /** The matching part of a value too long to show in full. */
  matched?: string;
  /** Other rules the same event matched. */
  also?: string[];
  /** Events that met the threshold, when the rule has one. */
  count: number;
  /** Repeats hidden by de-duplication since the previous alert with the same key. */
  suppressed: number;
}

export type Verdict = 'benign' | 'suspicious' | 'malicious';

export interface Analysis {
  verdict: Verdict;
  confidence: number;
  severity: Severity;
  summary: string;
  attackChain: string;
  actions: string[];
}

export type AlertStatus = 'recorded' | 'pending' | 'notified' | 'archived' | 'rate-limited';

export interface CollectorStatus {
  name: string;
  state: 'ok' | 'degraded' | 'down' | 'disabled';
  detail: string;
}

export type Emit = (event: HostEvent) => void;

export interface Collector {
  readonly name: string;
  start(emit: Emit): void;
  stop(): void;
  /** Take a single pass and return; used by `hostdog scan`. */
  once(emit: Emit): Promise<void>;
  status(): CollectorStatus;
}

export const rank = (s: Severity): number => SEVERITIES.indexOf(s);
export const isSeverity = (v: unknown): v is Severity => SEVERITIES.includes(v as Severity);
