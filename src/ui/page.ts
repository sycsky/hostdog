import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { publicAddress } from './proxy.ts';

/** Settings of the page that stays open. The file exists only while "hostdog ui enable" is in effect. */
export const PAGE_FILE = '/etc/hostdog/ui.json';

/** A password is never stored, only this. */
export interface PasswordHash {
  n: number;
  r: number;
  p: number;
  salt: string;
  hash: string;
}

export interface PageSettings {
  port: number;
  /** Forwarding address with {{port}}, or null when the page is only opened on 127.0.0.1. */
  proxyUrl: string | null;
  password: PasswordHash | null;
  /** Checksum of the token in a link that lets its holder choose a password, once. */
  setup: { hash: string; until: number } | null;
}

const COST = { n: 2 ** 15, r: 8, p: 3 };
const SETUP_MS = 24 * 3600_000;
export const MIN_PASSWORD = 10;
const MAX_PASSWORD = 200;
const COMMON = ['0123456789', '1234567890', '9876543210', 'qwertyuiop', '1q2w3e4r5t', 'password12', 'administrator', 'hostdog123'];

export const digest = (s: string): string => createHash('sha256').update(s).digest('base64url');
/** Compares without telling, through its timing, how much of the text was right. */
export const same = (a: string, b: string): boolean => timingSafeEqual(createHash('sha256').update(a).digest(), createHash('sha256').update(b).digest());

const derive = (password: string, salt: string, c: { n: number; r: number; p: number }): Promise<string> =>
  new Promise((resolve, reject) =>
    scrypt(password.normalize('NFKC'), Buffer.from(salt, 'base64url'), 32, { N: c.n, r: c.r, p: c.p, maxmem: 256 * c.n * c.r }, (e, key) => (e ? reject(e) : resolve(key.toString('base64url')))),
  );

export async function hashPassword(password: string): Promise<PasswordHash> {
  const salt = randomBytes(16).toString('base64url');
  return { ...COST, salt, hash: await derive(password, salt, COST) };
}

export const matches = async (password: string, h: PasswordHash): Promise<boolean> =>
  password.length <= MAX_PASSWORD && same(await derive(password, h.salt, h), h.hash);

/** Why a new password is not good enough, if so. */
export function weakness(password: string): 'short' | 'long' | 'simple' | undefined {
  if ([...password].length < MIN_PASSWORD) return 'short';
  if (password.length > MAX_PASSWORD) return 'long';
  const p = password.toLowerCase();
  if (new Set(p).size < 5 || COMMON.some((c) => p.startsWith(c) && p.length - c.length < 4)) return 'simple';
  return undefined;
}

export function newSetup(now = Date.now()): { token: string; setup: NonNullable<PageSettings['setup']> } {
  const token = randomBytes(32).toString('base64url');
  return { token, setup: { hash: digest(token), until: now + SETUP_MS } };
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const whole = (v: unknown, min: number, max: number): boolean => Number.isInteger(v) && (v as number) >= min && (v as number) <= max;
const text = (v: unknown, form: RegExp): boolean => typeof v === 'string' && form.test(v);

/** The bounds keep a damaged file from using up all memory. */
export const isPasswordHash = (v: unknown): v is PasswordHash =>
  isObject(v) && Object.keys(v).length === 5 && whole(v['n'], 2 ** 14, 2 ** 18) && Number.isInteger(Math.log2(v['n'] as number)) && whole(v['r'], 1, 16) && whole(v['p'], 1, 16) && text(v['salt'], /^[\w-]{22}$/) && text(v['hash'], /^[\w-]{43}$/);

/** Returns undefined when there is no such file. */
export function readPage(path = PAGE_FILE): PageSettings | undefined {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw new Error(`${path}: ${(e as Error).message}`);
  }
  const { port, proxyUrl, password, setup } = isObject(raw) ? raw : {};
  if (
    !whole(port, 1, 65535) || !(proxyUrl === null || typeof proxyUrl === 'string') || !(password === null || isPasswordHash(password)) ||
    !(setup === null || (isObject(setup) && text(setup['hash'], /^[\w-]{43}$/) && Number.isFinite(setup['until'])))
  ) throw new Error(`${path} is damaged: run "hostdog ui disable" and then "hostdog ui enable"`);
  return { port, proxyUrl, password, setup } as PageSettings;
}

/** Where the page is opened. */
export const pageAddress = (p: PageSettings): string => (p.proxyUrl ? publicAddress(p.proxyUrl, p.port).url : `http://127.0.0.1:${p.port}/`);
