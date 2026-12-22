import { readFileSync, readdirSync, readlinkSync } from 'node:fs';
import { endianness } from 'node:os';

export interface Socket {
  localIp: string;
  localPort: number;
  remoteIp: string;
  remotePort: number;
  state: string;
  uid: number;
  inode: string;
}

const LITTLE = endianness() === 'LE';

/** Addresses in /proc/net/tcp are 32-bit words in host byte order. */
export function parseHexIp(hex: string): string {
  const bytes: number[] = [];
  for (let w = 0; w < hex.length; w += 8) {
    const word = [0, 2, 4, 6].map((i) => parseInt(hex.slice(w + i, w + i + 2), 16));
    bytes.push(...(LITTLE ? word.reverse() : word));
  }
  if (bytes.length === 4) return bytes.join('.');
  if (bytes.slice(0, 10).every((b) => b === 0) && bytes[10] === 0xff && bytes[11] === 0xff) return bytes.slice(12).join('.');
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) groups.push(((bytes[i]! << 8) | bytes[i + 1]!).toString(16));
  // Shorten the longest run of zero groups to "::".
  let best = { at: -1, len: 1 };
  for (let i = 0; i < 8; i++) {
    let len = 0;
    while (i + len < 8 && groups[i + len] === '0') len++;
    if (len > best.len) best = { at: i, len };
    if (len) i += len - 1;
  }
  if (best.at < 0) return groups.join(':');
  return `${groups.slice(0, best.at).join(':')}::${groups.slice(best.at + best.len).join(':')}`;
}

export function parseNetTcp(text: string): Socket[] {
  const out: Socket[] = [];
  for (const line of text.split('\n').slice(1)) {
    const p = line.trim().split(/\s+/);
    if (p.length < 10) continue;
    const [lip = '', lport = ''] = p[1]!.split(':');
    const [rip = '', rport = ''] = p[2]!.split(':');
    out.push({
      localIp: parseHexIp(lip),
      localPort: parseInt(lport, 16),
      remoteIp: parseHexIp(rip),
      remotePort: parseInt(rport, 16),
      state: p[3]!,
      uid: Number(p[7]),
      inode: p[9]!,
    });
  }
  return out;
}

export const ESTABLISHED = '01';
export const LISTEN = '0A';

export function readSockets(base = '/proc/net'): Socket[] {
  const out: Socket[] = [];
  for (const f of ['tcp', 'tcp6']) {
    try {
      out.push(...parseNetTcp(readFileSync(`${base}/${f}`, 'latin1')));
    } catch {
      // tcp6 is absent when IPv6 is off
    }
  }
  return out;
}

export const isLoopback = (ip: string): boolean => ip.startsWith('127.') || ip === '::1';

export function isPrivate(ip: string): boolean {
  if (isLoopback(ip) || ip === '0.0.0.0' || ip === '::') return true;
  if (/^(10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip)) return true;
  return /^(f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):/i.test(ip);
}

export function listPids(): number[] {
  return readdirSync('/proc').filter((d) => /^\d+$/.test(d)).map(Number);
}

/** Finds the processes holding the given socket inodes. Needs root-like rights for other users' processes. */
export function pidsByInode(inodes: Set<string>): Map<string, number> {
  const found = new Map<string, number>();
  if (inodes.size === 0) return found;
  for (const pid of listPids()) {
    let fds: string[];
    try {
      fds = readdirSync(`/proc/${pid}/fd`);
    } catch {
      continue;
    }
    for (const fd of fds) {
      try {
        const m = /^socket:\[(\d+)\]$/.exec(readlinkSync(`/proc/${pid}/fd/${fd}`));
        if (m && inodes.has(m[1]!) && !found.has(m[1]!)) found.set(m[1]!, pid);
      } catch {
        // the descriptor closed while we were looking
      }
    }
    if (found.size === inodes.size) break;
  }
  return found;
}
