import { spawn, type ChildProcess } from 'node:child_process';
import { cleanText, clip } from '../util.ts';
import { agentCommand, run } from './runner.ts';

/**
 * Signing in to Claude Code with the owner's own account. Claude Code does all of it: it makes the link, exchanges the
 * code and keeps the credentials in its own file. hostdog passes the link and the code along and stores neither.
 */

export type Method = 'claudeai' | 'console';

export interface Account {
  signedIn: boolean;
  email: string;
  plan: string;
  expires: string | null;
}

const ENV = { CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1', DISABLE_AUTOUPDATER: '1' };
const LINK_WAIT_MS = 30_000;
const CODE_WAIT_MS = 60_000;
/** Claude Code's links stay valid for about this long. */
const SESSION_MS = 10 * 60_000;

/** Reads who is signed in, or returns null when this Claude Code cannot say. */
export async function readAccount(path: string, stateDir: string): Promise<Account | null> {
  const c = agentCommand(path, ['auth', 'status', '--json'], stateDir, ENV);
  try {
    // Exits with 1 when nobody is signed in, but prints the same JSON.
    const out = await run(c.command, c.args, { cwd: c.cwd, env: c.env, input: '', timeoutMs: 15_000 });
    const o = JSON.parse(out) as Record<string, unknown>;
    if (typeof o['loggedIn'] !== 'boolean') return null;
    const text = (k: string): string => (typeof o[k] === 'string' ? clip(cleanText(o[k]), 200) : '');
    return { signedIn: o['loggedIn'], email: text('email'), plan: text('subscriptionType'), expires: text('loginExpiresAt') || null };
  } catch {
    return null;
  }
}

export async function signOut(path: string, stateDir: string): Promise<void> {
  const c = agentCommand(path, ['auth', 'logout'], stateDir, ENV);
  await run(c.command, c.args, { cwd: c.cwd, env: c.env, input: '', timeoutMs: 20_000 });
}

/** Arguments for signing in from a terminal, where Claude Code talks to the person directly. */
export const loginCommand = (path: string, method: Method, stateDir: string) =>
  agentCommand(path, ['auth', 'login', `--${method}`], stateDir, {
    ...ENV,
    // A name that does not exist: the browser belongs on the person's own computer, not on the server.
    BROWSER: 'hostdog-no-browser',
  });

/** The link is shown as something to click, so it has to lead to Anthropic. */
export function signInLink(output: string): string | undefined {
  // Only complete once whitespace follows it.
  const url = /https:\/\/\S+(?=\s)/.exec(output)?.[0];
  if (!url) return undefined;
  const { hostname } = new URL(url);
  if (!/(^|\.)(claude\.ai|claude\.com|anthropic\.com)$/.test(hostname)) throw new Error(`unexpected sign-in address: ${hostname}`);
  return url;
}

export class LoginError extends Error {
  /** True when the same link still works, for example after an incomplete paste. */
  readonly retry: boolean;
  constructor(message: string, retry = false) {
    super(message);
    this.retry = retry;
  }
}

/** One sign-in at a time, kept open between showing the link and receiving the code. */
export class Login {
  private child: ChildProcess | undefined;
  private timer: NodeJS.Timeout | undefined;
  private out = '';
  private err = '';
  private exited: Promise<number | null> = Promise.resolve(null);

  async start(path: string, method: Method, stateDir: string): Promise<string> {
    this.cancel();
    const c = loginCommand(path, method, stateDir);
    const child = spawn(c.command, c.args, { cwd: c.cwd, env: c.env, stdio: ['pipe', 'pipe', 'pipe'], detached: true });
    this.child = child;
    this.out = this.err = '';
    this.timer = setTimeout(() => this.cancel(), SESSION_MS);
    child.stdin.on('error', () => {}); // it may have exited already
    child.stderr.on('data', (d: Buffer) => {
      if (this.child === child) this.err = (this.err + d.toString()).slice(-4000);
    });
    this.exited = new Promise((resolve) => {
      child.on('error', (e) => {
        this.err += e.message;
        resolve(null);
      });
      child.on('close', resolve);
    });
    const exited = this.exited;
    let wait: NodeJS.Timeout | undefined;
    try {
      return await new Promise<string>((resolve, reject) => {
        wait = setTimeout(() => reject(new LoginError('Claude Code did not print a sign-in link')), LINK_WAIT_MS);
        child.stdout.on('data', (d: Buffer) => {
          if (this.child !== child) return;
          this.out = (this.out + d.toString()).slice(-8000);
          try {
            const url = signInLink(this.out);
            if (url) resolve(url);
          } catch (e) {
            reject(e as Error);
          }
        });
        void exited.then(() => reject(new LoginError(this.child === child ? this.reason() : 'cancelled')));
      });
    } catch (e) {
      if (this.child === child) this.cancel();
      throw e;
    } finally {
      clearTimeout(wait);
    }
  }

  /** Hands over the code from Anthropic's page. Resolves once Claude Code has signed in. */
  async submit(raw: string): Promise<void> {
    const child = this.child;
    if (!child || child.exitCode !== null) throw new LoginError('this sign-in has expired; get a new link');
    const code = raw.trim();
    if (!/^[\x21-\x7e]{8,4096}$/.test(code)) throw new LoginError('that is not a complete code', true);
    this.err = '';
    child.stdin!.write(`${code}\n`);
    const started = Date.now();
    const exit = await new Promise<number | null | 'waiting' | 'again'>((resolve) => {
      void this.exited.then(resolve);
      // When a code is incomplete, Claude Code says so and keeps asking. When it is refused, it says so and exits.
      let complained = 0;
      const poll = setInterval(() => {
        const now = Date.now();
        if (this.err.trim()) complained ||= now;
        const done = complained && now - complained > 1000 ? 'again' : now - started > CODE_WAIT_MS ? 'waiting' : undefined;
        if (!done) return;
        clearInterval(poll);
        resolve(done);
      }, 200);
      void this.exited.then(() => clearInterval(poll));
    });
    if (exit === 0) return this.cancel();
    const reason = this.reason();
    if (exit === 'again' && this.child === child) throw new LoginError(reason, true);
    this.cancel();
    throw new LoginError(exit === 'waiting' ? 'Claude Code did not answer; get a new link' : reason);
  }

  private reason(): string {
    return clip(cleanText(this.err).replace(/\s+/g, ' ').trim(), 300) || 'Claude Code stopped without giving a reason';
  }

  cancel(): void {
    clearTimeout(this.timer);
    const { child } = this;
    this.child = undefined;
    if (!child || child.exitCode !== null || child.pid === undefined) return;
    try {
      process.kill(-child.pid, 'SIGTERM');
    } catch {
      // already gone
    }
  }
}
