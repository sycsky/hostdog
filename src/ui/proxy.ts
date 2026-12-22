/** The public address of a forwarded port, and what the browser will send as Host and Origin. */
export interface PublicAddress {
  url: string;
  host: string;
  origin: string;
}

/**
 * Fills in an address such as https://code.example.com/proxy/{{port}}/, the form code-server puts in
 * VSCODE_PROXY_URI. Only https is accepted: the link, webhook addresses and API keys travel over it.
 */
export function publicAddress(template: string, port: number): PublicAddress {
  const bad = (why: string): Error => new Error(`cannot use the forwarding address ${JSON.stringify(template)}: ${why}`);
  if (!template.includes('{{port}}')) throw bad('it must contain {{port}}');
  // code-server leaves out the scheme when it is started with --proxy-domain.
  const filled = (template.startsWith('//') ? `https:${template}` : template).replaceAll('{{port}}', String(port));
  let u: URL;
  try {
    u = new URL(filled);
  } catch {
    throw bad('it is not a complete URL; use --proxy-url https://<your code-server>/proxy/{{port}}/');
  }
  if (u.protocol !== 'https:') throw bad('it must use https, because secrets are sent through it');
  if (u.username || u.password || u.search || u.hash || /[{}*]/.test(u.host)) throw bad('only a plain host and path are allowed');
  // The page loads its files relative to this path, so it has to end with a slash.
  if (!u.pathname.endsWith('/')) u.pathname += '/';
  return { url: u.href, host: u.host, origin: u.origin };
}
