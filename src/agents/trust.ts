import { existsSync, lstatSync, realpathSync } from 'node:fs';
import { dirname } from 'node:path';

const STAFF_GID = 50;

/**
 * Says why other users could replace `path`, or returns undefined when only root (or we) can.
 * Checks the file, whatever it links to, and every directory above both.
 */
export function untrustedReason(path: string, ownUid = process.getuid?.() ?? 0): string | undefined {
  let real: string;
  try {
    real = realpathSync(path);
  } catch {
    return `${path} does not exist`;
  }
  // Debian marks systems where group staff may write to /usr/local with this file; staff counts as root there.
  const staffOk = existsSync('/etc/staff-group-for-usr-local');
  const checked = new Set<string>();
  for (const start of [path, real]) {
    for (let p = start; !checked.has(p); p = dirname(p)) {
      checked.add(p);
      const st = lstatSync(p);
      if (st.uid !== 0 && st.uid !== ownUid) return `${p} is owned by uid ${st.uid}, not root`;
      if (st.isSymbolicLink()) continue; // permission bits of a link mean nothing
      const sticky = st.isDirectory() && (st.mode & 0o1000) !== 0;
      if (st.mode & 0o002 && !sticky) return `${p} is writable by everyone`;
      if (st.mode & 0o020 && !sticky && st.gid !== 0 && !(staffOk && st.gid === STAFF_GID)) return `${p} is writable by group ${st.gid}`;
    }
  }
  return undefined;
}
