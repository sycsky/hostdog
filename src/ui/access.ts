import { randomBytes } from 'node:crypto';
import { errorText, log } from '../util.ts';
import { digest, hashPassword, matches, readPage, same, weakness, type PageSettings, type PasswordHash } from './page.ts';

const SESSION_MS = 30 * 24 * 3600_000;
const MAX_SESSIONS = 20;
/** Wrong passwords in a row before the next try has to wait: 30 seconds, then twice as long each time. */
const FREE_TRIES = 5;
const FIRST_WAIT = 30_000;
const LONGEST_WAIT = 15 * 60_000;
const MAX_QUEUE = 8;

/** Only checksums are kept, so reading the database does not help to get in. */
interface Session {
  hash: string;
  /** Salt of the password it was opened with. Choosing another password therefore ends it. */
  salt: string;
  until: number;
}

export type Answer =
  | { ok: true; session?: string }
  | { ok: false; code: 'wrong' | 'wait' | 'link' | 'short' | 'long' | 'simple' | 'failed'; /** Seconds until the next try. */ wait?: number; error?: string };

export interface AccessOptions {
  /** Settings of the page. Read each time, because a command in the terminal may change them. */
  file: string;
  write: (password: PasswordHash) => Promise<{ ok: boolean; error?: string }>;
  load: () => string | undefined;
  save: (sessions: string) => void;
  now?: () => number;
}

/** Signing in with a password, for the page that stays open. */
export class Access {
  private readonly o: AccessOptions;
  private readonly now: () => number;
  private sessions: Session[];
  private failures = 0;
  private lockedUntil = 0;
  private queue: Promise<unknown> = Promise.resolve();
  private queued = 0;

  constructor(o: AccessOptions) {
    this.o = o;
    this.now = o.now ?? Date.now;
    this.sessions = JSON.parse(o.load() || '[]') as Session[];
  }

  private page(): PageSettings | undefined {
    try {
      return readPage(this.o.file);
    } catch (e) {
      log('error', errorText(e));
      return undefined;
    }
  }

  /** What someone who is not signed in has to do. "setup": no password was chosen yet. */
  mode(): 'password' | 'setup' {
    return this.page()?.password ? 'password' : 'setup';
  }

  valid(session: string): boolean {
    const hash = digest(session);
    const s = this.sessions.find((x) => x.hash === hash);
    return s !== undefined && s.until > this.now() && s.salt === this.page()?.password?.salt;
  }

  signOut(session: string): void {
    this.keep(this.sessions.filter((s) => s.hash !== digest(session)));
  }

  signIn(password: unknown): Promise<Answer> {
    return this.inTurn(async () => {
      const page = this.page();
      if (!page?.password) return { ok: false, code: 'link' };
      return (await this.check(password, page.password)) ?? this.open(page.password.salt);
    });
  }

  /** Someone with a link from "hostdog ui enable" or "hostdog ui password". Without a password, only checks the link. */
  setUp(token: string, password: unknown): Promise<Answer> {
    return this.inTurn(async () => {
      const setup = this.page()?.setup;
      if (!setup || setup.until < this.now() || !same(digest(token), setup.hash)) return { ok: false, code: 'link' };
      return password === undefined ? { ok: true } : this.choose(password);
    });
  }

  change(current: unknown, password: unknown): Promise<Answer> {
    return this.inTurn(async () => {
      const page = this.page();
      if (!page?.password) return { ok: false, code: 'link' };
      return (await this.check(current, page.password)) ?? this.choose(password);
    });
  }

  /** One at a time: each check needs 32 MB, and guesses made in parallel must not escape the limit. */
  private async inTurn(fn: () => Promise<Answer>): Promise<Answer> {
    if (this.queued >= MAX_QUEUE) return { ok: false, code: 'wait', wait: 5 };
    this.queued++;
    const turn = this.queue.then(fn);
    this.queue = turn.catch(() => {});
    try {
      return await turn;
    } finally {
      this.queued--;
    }
  }

  private waiting(): { wait?: number } {
    const ms = this.lockedUntil - this.now();
    return ms > 0 ? { wait: Math.ceil(ms / 1000) } : {};
  }

  /** Returns nothing when the password is right. */
  private async check(password: unknown, against: PasswordHash): Promise<Answer | undefined> {
    const locked = this.waiting();
    if (locked.wait) return { ok: false, code: 'wait', ...locked };
    if (typeof password === 'string' && (await matches(password, against))) {
      this.failures = 0;
      return undefined;
    }
    this.failures++;
    if (this.failures >= FREE_TRIES) this.lockedUntil = this.now() + Math.min(LONGEST_WAIT, FIRST_WAIT * 2 ** (this.failures - FREE_TRIES));
    // The monitor reads this line, see collectors/journal.ts.
    log('warn', `wrong password for the page, ${this.failures} in a row`);
    return { ok: false, code: 'wrong', ...this.waiting() };
  }

  private async choose(password: unknown): Promise<Answer> {
    const text = typeof password === 'string' ? password : '';
    const code = weakness(text);
    if (code) return { ok: false, code };
    const next = await hashPassword(text);
    const r = await this.o.write(next);
    if (!r.ok) return { ok: false, code: 'failed', ...(r.error ? { error: r.error } : {}) };
    this.failures = 0;
    this.lockedUntil = 0;
    return this.open(next.salt);
  }

  private open(salt: string): Answer {
    const session = randomBytes(32).toString('base64url');
    this.keep([{ hash: digest(session), salt, until: this.now() + SESSION_MS }, ...this.sessions.filter((s) => s.salt === salt && s.until > this.now())].slice(0, MAX_SESSIONS));
    return { ok: true, session };
  }

  private keep(sessions: Session[]): void {
    this.sessions = sessions;
    this.o.save(JSON.stringify(sessions));
  }
}
