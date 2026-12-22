import { spawnSync } from 'node:child_process';
import { existsSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { INSTALL_DIR, readConfig, SYSTEM_CONFIG } from '../config.ts';
import { must, nodeSource, pageUnitFile, PAGE_UNIT, PAGE_UNIT_PATH, requireRoot, restartUnits, USER, writePrivateFile } from '../install.ts';
import { newSetup, PAGE_FILE, pageAddress, readPage, type PageSettings } from './page.ts';
import { publicAddress } from './proxy.ts';

type Say = (s: string) => void;
const chinese = (): boolean => readConfig(SYSTEM_CONFIG)?.lang === 'zh';

const write = (p: PageSettings): void => writePrivateFile(PAGE_FILE, `${JSON.stringify(p, null, 2)}\n`, Number(must('id', ['-g', USER])));

const portFree = (port: number): Promise<boolean> =>
  new Promise((resolve) => {
    const s = createServer();
    s.once('error', () => resolve(false));
    s.listen(port, '127.0.0.1', () => s.close(() => resolve(true)));
  });

function describe(p: PageSettings, token: string | undefined, say: Say): void {
  const zh = chinese();
  const url = pageAddress(p);
  say(zh ? `\n网页一直开着，开机自动启动，地址固定，可以存为书签：\n\n  ${url}\n` : `\nThe page is always open, also after a reboot. You can bookmark this address:\n\n  ${url}\n`);
  if (p.proxyUrl) say(zh ? '请用已登录 code-server 的浏览器打开。' : 'Use the browser in which you are signed in to code-server.');
  else say(zh ? `服务器在远程时，先在你自己的电脑上运行：ssh -L ${p.port}:127.0.0.1:${p.port} 用户名@服务器地址` : `If this server is remote, first run on your own computer: ssh -L ${p.port}:127.0.0.1:${p.port} you@your-server`);
  if (token) say(zh ? `\n打开下面的链接设置密码（24 小时内有效，只能用一次，请勿分享）：\n\n  ${url}#setup=${token}\n` : `\nOpen this link to choose a password (it works once, within 24 hours; do not share it):\n\n  ${url}#setup=${token}\n`);
  else say(zh ? '\n忘记密码：hostdog ui password\n关闭网页：hostdog ui disable' : '\nForgot the password: hostdog ui password\nClose the page: hostdog ui disable');
}

function current(): PageSettings {
  const page = existsSync(PAGE_UNIT_PATH) ? readPage() : undefined;
  if (!page) throw new Error('the page is not kept open: run "hostdog ui enable" first');
  return page;
}

/** For "hostdog ui" while the page is open anyway. */
export const showPage = (say: Say): void => describe(current(), undefined, say);

/** Runs as root. Settings that are not given stay as they are. */
export async function enablePage(o: { port?: number | undefined; proxyUrl?: string | undefined }, say: Say): Promise<void> {
  requireRoot();
  if (!existsSync(SYSTEM_CONFIG)) throw new Error('hostdog is not set up yet: run "hostdog setup"');
  const old = existsSync(PAGE_UNIT_PATH) ? readPage() : undefined;
  const next: PageSettings = { port: o.port ?? old?.port ?? 8377, proxyUrl: o.proxyUrl ?? old?.proxyUrl ?? null, password: old?.password ?? null, setup: null };
  if (!Number.isInteger(next.port) || next.port < 1 || next.port > 65535) throw new Error('--port needs a number from 1 to 65535');
  if (next.proxyUrl) publicAddress(next.proxyUrl, next.port);
  const link = next.password ? undefined : newSetup();
  if (link) next.setup = link.setup;

  if (old) must('systemctl', ['stop', PAGE_UNIT]);
  if (!(await portFree(next.port))) {
    if (old) must('systemctl', ['start', PAGE_UNIT]);
    throw new Error(`port ${next.port} is in use: close an open "hostdog ui", or choose another port with --port`);
  }
  try {
    write(next);
    writeFileSync(PAGE_UNIT_PATH, pageUnitFile(existsSync(`${INSTALL_DIR}/bin/node`) ? `${INSTALL_DIR}/bin/node` : nodeSource().path), { mode: 0o644 });
    must('systemctl', ['daemon-reload']);
    must('systemctl', ['enable', PAGE_UNIT]);
    restartUnits([PAGE_UNIT]);
  } catch (e) {
    if (old) {
      write(old);
      must('systemctl', ['restart', PAGE_UNIT]);
    } else disablePage(() => {});
    throw e;
  }
  describe(next, link?.token, say);
}

/** Runs as root. The old password keeps working until the link is used. */
export function renewPassword(say: Say): void {
  requireRoot();
  const { token, setup } = newSetup();
  const page = { ...current(), setup };
  write(page);
  describe(page, token, say);
  if (page.password) say(chinese() ? '设置新密码之前，原密码仍然有效；设置之后，所有浏览器都要重新登录。' : 'The current password works until you choose a new one. After that, every browser has to sign in again.');
}

/** Runs as root. */
export function disablePage(say: Say): void {
  requireRoot();
  spawnSync('systemctl', ['disable', '--now', PAGE_UNIT], { stdio: 'ignore' });
  rmSync(PAGE_UNIT_PATH, { force: true });
  rmSync(PAGE_FILE, { force: true });
  spawnSync('systemctl', ['daemon-reload'], { stdio: 'ignore' });
  say(chinese() ? '网页已关闭，密码已删除。监控继续运行。' : 'The page is closed and its password deleted. The monitor keeps running.');
}
