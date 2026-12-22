// Alert content comes from attackers. Text is only ever set through textContent, never as HTML.
import { ICONS } from './icons.js';

/** Creates an element. Strings become text nodes; empty children are skipped. */
export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'vars') for (const [name, value] of Object.entries(v)) el.style.setProperty(name, value);
    else if (k === 'value' || k === 'checked' || k === 'disabled') el[k] = v;
    else el.setAttribute(k === 'cls' ? 'class' : k, v === true ? '' : v);
  }
  el.append(...flat(children));
  return el;
}
export const flat = (children) => children.flat(4).filter((c) => c !== null && c !== undefined && c !== false && c !== '');

const SVG = 'http://www.w3.org/2000/svg';
function svg(tag, attrs) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  return el;
}

export function icon(name, cls = '') {
  const el = svg('svg', { viewBox: '0 0 24 24', class: `i ${cls}`, 'aria-hidden': 'true' });
  el.append(...ICONS[name].map(([tag, attrs]) => svg(tag, attrs)));
  return el;
}

/** The guard dog. */
export function logo() {
  const el = svg('svg', { viewBox: '0 0 24 24', class: 'logo', 'aria-hidden': 'true' });
  el.append(
    svg('path', { class: 'head', d: 'M4.2 1.8c1.9.5 3.5 1.6 4.5 3.1h6.6c1-1.5 2.6-2.6 4.5-3.1.7 2.9.8 5.8.3 8.6-.5 3-1.8 5-3.4 6.9L14.3 21c-1.2 1.4-3.4 1.4-4.6 0l-2.4-3.7c-1.6-1.9-2.9-3.9-3.4-6.9-.5-2.8-.4-5.7.3-8.6z' }),
    svg('path', { class: 'face', d: 'M8.3 10.7h.01M15.7 10.7h.01M10.6 16.3h2.8L12 18z' }),
  );
  return el;
}

export function button(label, props = {}, name) {
  const { cls = '', ...rest } = props;
  return h('button', { type: 'button', cls: `btn ${cls}`, ...rest }, name && icon(name), h('span', {}, label));
}
export const iconButton = (label, name, onclick, props = {}) =>
  h('button', { type: 'button', cls: 'btn ghost square', 'aria-label': label, title: label, onclick, ...props }, icon(name));

export function toast(kind, text, action) {
  const box = document.getElementById('toasts');
  const el = h('div', { cls: `toast ${kind}` }, icon({ ok: 'circle-check', bad: 'circle-alert', news: 'triangle-alert' }[kind]), h('span', { cls: 'grow wrap' }, text),
    action && h('button', { type: 'button', cls: 'link', onclick: () => { el.remove(); action.run(); } }, action.label));
  while (box.children.length >= 3) box.firstChild.remove();
  box.append(el);
  setTimeout(() => el.remove(), kind === 'ok' ? 5000 : 10_000);
}

/** A native dialog, so focus stays inside and Escape closes it. kind: "modal" or "drawer". */
export function dialog(kind, label, onclose = () => {}) {
  const el = h('dialog', { cls: kind, 'aria-label': label });
  el.addEventListener('mousedown', (e) => { if (e.target === el) el.close(); });
  el.addEventListener('close', () => { el.remove(); onclose(); });
  document.body.append(el);
  el.showModal();
  return el;
}

/** What stays in the browser after the tab is closed. Browsers may block it. */
const blocked = (fn) => {
  try {
    return fn();
  } catch {
    return null;
  }
};
export const storage = {
  get: (k) => blocked(() => localStorage.getItem(k)),
  set: (k, v) => blocked(() => localStorage.setItem(k, v)),
  remove: (k) => blocked(() => localStorage.removeItem(k)),
};

export async function copy(text, button) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    return;
  }
  const old = [...button.childNodes];
  button.replaceChildren(icon('check'));
  setTimeout(() => button.replaceChildren(...old), 1200);
}
