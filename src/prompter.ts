import { createInterface, type Interface } from 'node:readline';
import { Writable } from 'node:stream';

export class Cancelled extends Error {}

/** Line-based questions. Works on a terminal and with piped input, and can hide what is typed. */
export class Prompter {
  private readonly rl: Interface;
  private readonly lines: string[] = [];
  private waiting: { resolve: (s: string) => void; reject: (e: Error) => void } | undefined;
  private closed = false;
  private muted = false;

  constructor() {
    const output = new Writable({
      write: (chunk, _enc, cb) => {
        if (!this.muted) process.stdout.write(chunk as Buffer);
        cb();
      },
    });
    this.rl = createInterface({ input: process.stdin, output, terminal: Boolean(process.stdin.isTTY) });
    this.rl.on('line', (l) => {
      if (this.waiting) {
        this.waiting.resolve(l);
        this.waiting = undefined;
      } else this.lines.push(l);
    });
    this.rl.on('close', () => {
      this.closed = true;
      this.waiting?.reject(new Cancelled('input ended'));
    });
  }

  close(): void {
    this.rl.close();
  }

  private read(): Promise<string> {
    const ready = this.lines.shift();
    if (ready !== undefined) return Promise.resolve(ready);
    if (this.closed) return Promise.reject(new Cancelled('input ended'));
    return new Promise((resolve, reject) => {
      this.waiting = { resolve, reject };
    });
  }

  async ask(question: string, fallback = ''): Promise<string> {
    process.stdout.write(`${question}${fallback ? ` [${fallback}]` : ''}: `);
    return (await this.read()).trim() || fallback;
  }

  async secret(question: string): Promise<string> {
    process.stdout.write(`${question}: `);
    this.muted = true;
    try {
      return (await this.read()).trim();
    } finally {
      this.muted = false;
      process.stdout.write('\n');
    }
  }

  async yes(question: string, fallback: boolean): Promise<boolean> {
    for (;;) {
      const a = (await this.ask(`${question} (${fallback ? 'Y/n' : 'y/N'})`)).toLowerCase();
      if (!a) return fallback;
      if (['y', 'yes', '是'].includes(a)) return true;
      if (['n', 'no', '否'].includes(a)) return false;
    }
  }

  async choose(question: string, options: string[], fallback = 0): Promise<number> {
    process.stdout.write(`\n${question}\n${options.map((o, i) => `  ${i + 1}) ${o}`).join('\n')}\n`);
    for (;;) {
      const n = Number(await this.ask('>', String(fallback + 1)));
      if (Number.isInteger(n) && n >= 1 && n <= options.length) return n - 1;
    }
  }
}
