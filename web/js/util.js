// Small helpers. Everything from a capture goes through textContent, never
// through markup: names in a capture are written by strangers.

const SVG = 'http://www.w3.org/2000/svg';

function fill(node, props, kids) {
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else if (k === 'css') for (const [p, x] of Object.entries(v)) node.style.setProperty(p, x);
    else if (k === 'value') node.value = v;
    else node.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat(9)) {
    if (kid === undefined || kid === null || kid === false) continue;
    node.append(kid.nodeType ? kid : String(kid));
  }
  return node;
}
export const el = (tag, props, ...kids) => fill(document.createElement(tag), props, kids);
export const svg = (tag, props, ...kids) => fill(document.createElementNS(SVG, tag), props, kids);
export const $ = (sel, root = document) => root.querySelector(sel);

export const int = n => Math.round(n).toLocaleString('en-US');
export const plural = (n, one, many = one + 's') => `${int(n)} ${n === 1 ? one : many}`;
export const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
export const r1 = n => Math.round(n * 10) / 10;

export function size(b) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let u = 0;
  while (b >= 999.5 && u < 4) { b /= 1000; u++; }
  return `${u === 0 || b >= 99.5 ? Math.round(b) : Math.round(b * 10) / 10}\u00a0${units[u]}`;
}

const pad = (n, w = 2) => String(n).padStart(w, '0');
export const zone = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
export const day = ms => { const d = new Date(ms); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; };
export const clock = (ms, fine) => { const d = new Date(ms); return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}${fine ? '.' + pad(d.getMilliseconds(), 3) : ''}`; };
export const when = (a, b) => day(a) === day(b) ? `${day(a)}, ${clock(a)} to ${clock(b)}` : `${day(a)} ${clock(a)} to ${day(b)} ${clock(b)}`;

export function lasting(ms) {
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const s = ms / 1000;
  if (s < 120) return `${s < 10 ? Math.round(s * 10) / 10 : Math.round(s)} s`;
  if (s < 7200) return `${Math.round(s / 60)} min`;
  if (s < 172800) return `${Math.round(s / 360) / 10} h`;
  return `${Math.round(s / 86400)} days`;
}

export function debounce(fn, ms) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

// text width without touching the page
const pen = document.createElement('canvas').getContext('2d');
export function measure(text, font) { pen.font = font; return pen.measureText(text).width; }
export function cut(text, font, width) {
  if (measure(text, font) <= width) return text;
  let lo = 0, hi = text.length;
  while (lo < hi) { const m = (lo + hi + 1) >> 1; if (measure(text.slice(0, m).trimEnd() + '…', font) <= width) lo = m; else hi = m - 1; }
  return text.slice(0, lo).trimEnd() + '…';
}

// put a tooltip beside a point of the window, inside its box
export function seat(tip, box, x, y) {
  const b = box.getBoundingClientRect(), w = tip.offsetWidth, h = tip.offsetHeight, left = x + 18 + w > innerWidth - 8 ? x - w - 14 : x + 18;
  tip.style.left = clamp(left - b.left, 0, Math.max(0, b.width - w)) + 'px';
  tip.style.top = clamp(y + 16 + h > innerHeight - 8 ? y - h - 10 : y + 16, 8, innerHeight) - b.top + 'px';
}

export const calm = () => matchMedia('(prefers-reduced-motion: reduce)').matches;

export const keep = {
  get(k, def) { try { return JSON.parse(localStorage.getItem('nakadi.' + k)) ?? def; } catch { return def; } },
  set(k, v) { try { localStorage.setItem('nakadi.' + k, JSON.stringify(v)); } catch { /* private window */ } },
};

export async function copy(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch { /* plain http has no clipboard */ }
  const t = el('textarea', { class: 'offscreen', value: text });
  (document.querySelector('dialog[open]') || document.body).append(t);
  t.select();
  const ok = document.execCommand('copy');
  t.remove();
  return ok;
}

const shapes = {
  search: 'M8.5 3.5a5 5 0 1 0 0 10a5 5 0 0 0 0-10M12.2 12.2L16.5 16.5',
  threads: 'M2 4C9 4 9 9 18 9M2 10C9 10 9 11.5 18 11.5M2 16C9 16 9 14 18 14',
  orbit: 'M10 3a7 7 0 1 0 0 14a7 7 0 0 0 0-14M10 8.2a1.8 1.8 0 1 0 0 3.6a1.8 1.8 0 0 0 0-3.6',
  towers: 'M10 2.5L16.5 6V14L10 17.5L3.5 14V6ZM3.5 6L10 9.5L16.5 6M10 9.5V17.5',
  every: 'M2 5H4M9 5H11M16 5H18M2 10H4M9 10H11M16 10H18M2 15H4M9 15H11M16 15H18M4 3.6H9V6.4H4ZM11 3.6H16V6.4H11ZM4 8.6H9V11.4H4ZM11 8.6H16V11.4H11ZM4 13.6H9V16.4H4ZM11 13.6H16V16.4H11Z',
  list: 'M3 5H17M3 10H17M3 15H17',
  close: 'M5 5L15 15M15 5L5 15',
  play: 'M6 3.5L16 10L6 16.5Z',
  pause: 'M6.5 4V16M13.5 4V16',
  more: 'M10 4.5V4.6M10 10V10.1M10 15.5V15.6',
  up: 'M5 12L10 7L15 12',
  down: 'M5 8L10 13L15 8',
  back: 'M12 4.5L6.5 10L12 15.5',
  file: 'M5 2.5H11.5L15.5 6.5V17.5H5ZM11.5 2.5V6.5H15.5',
  copy: 'M7 7H16V16H7ZM4 13V4H13',
};
export function icon(name, px = 20) {
  const solid = name === 'play';
  return svg('svg', { 'aria-hidden': 'true', width: px, height: px, viewBox: '0 0 20 20', class: 'icon', fill: solid ? 'currentColor' : 'none', stroke: 'currentColor',
    'stroke-width': name === 'more' ? 3 : 1.7, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }, svg('path', { d: shapes[name] }));
}
