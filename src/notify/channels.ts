import { createHmac } from 'node:crypto';
import type { ChannelConfig } from '../config.ts';
import type { Message } from '../format.ts';
import { clip, errorText } from '../util.ts';

export interface Request {
  url: string;
  body: unknown;
  headers?: Record<string, string>;
  /** Chat services report failures with HTTP 200, so the body has to be checked too. */
  ok: (json: Record<string, unknown> | undefined, text: string) => boolean;
}

/** Builds the HTTP request. Messages are always plain text, so attacker-controlled content cannot become markup. */
export function buildRequest(c: ChannelConfig, m: Message, now = Date.now()): Request {
  const text = `${m.title}\n${m.text}`;
  switch (c.type) {
    case 'feishu': {
      // Feishu expands <at user_id="all"> even in text messages.
      const body: Record<string, unknown> = {
        msg_type: 'text',
        content: { text: clip(text, 9000).replaceAll('<', '＜').replaceAll('>', '＞') },
      };
      if (c.secret) {
        const timestamp = String(Math.floor(now / 1000));
        body['timestamp'] = timestamp;
        body['sign'] = createHmac('sha256', `${timestamp}\n${c.secret}`).digest('base64');
      }
      return { url: c.url!, body, ok: (j) => (j?.['code'] ?? j?.['StatusCode']) === 0 };
    }
    case 'dingtalk': {
      const url = new URL(c.url!);
      if (c.secret) {
        url.searchParams.set('timestamp', String(now));
        url.searchParams.set('sign', createHmac('sha256', c.secret).update(`${now}\n${c.secret}`).digest('base64'));
      }
      return { url: url.href, body: { msgtype: 'text', text: { content: clip(text, 5000) } }, ok: (j) => j?.['errcode'] === 0 };
    }
    case 'wecom': {
      // WeCom limits text messages to 2048 bytes, not characters.
      let content = text;
      while (Buffer.byteLength(content) > 2000) content = content.slice(0, Math.floor(content.length * 0.9));
      if (content !== text) content += '\n…';
      return { url: c.url!, body: { msgtype: 'text', text: { content } }, ok: (j) => j?.['errcode'] === 0 };
    }
    case 'telegram':
      return {
        url: `https://api.telegram.org/bot${c.token}/sendMessage`,
        body: { chat_id: c.chatId, text: clip(text, 4000), link_preview_options: { is_disabled: true } },
        ok: (j) => j?.['ok'] === true,
      };
    case 'slack': {
      const escaped = clip(text, 10_000).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
      return { url: c.url!, body: { text: escaped, mrkdwn: false, unfurl_links: false }, ok: (_, t) => t.trim() === 'ok' };
    }
    case 'webhook': {
      const body = { title: m.title, text: m.text, severity: m.severity, data: m.data ?? null };
      const headers: Record<string, string> = {};
      if (c.secret) headers['x-hostdog-signature'] = `sha256=${createHmac('sha256', c.secret).update(JSON.stringify(body)).digest('hex')}`;
      return { url: c.url!, body, headers, ok: () => true };
    }
  }
}

export async function send(c: ChannelConfig, m: Message): Promise<void> {
  const r = buildRequest(c, m);
  let status: number;
  let text: string;
  try {
    const res = await fetch(r.url, {
      method: 'POST',
      headers: { 'content-type': 'application/json; charset=utf-8', ...r.headers },
      body: JSON.stringify(r.body),
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });
    status = res.status;
    text = (await res.text()).slice(0, 2000);
  } catch (e) {
    // Never include the URL: for these services it is the credential.
    throw new Error(`${c.type}: ${errorText(e)}`);
  }
  let json: Record<string, unknown> | undefined;
  try {
    json = JSON.parse(text) as Record<string, unknown>;
  } catch {
    // Slack answers in plain text
  }
  if (status < 200 || status > 299 || !r.ok(json, text)) throw new Error(`${c.type}: HTTP ${status} ${clip(text, 200)}`);
}

/** Stable name for the outbox. It contains no secret. */
export const channelKey = (c: ChannelConfig, index: number): string => `${index}:${c.type}`;
