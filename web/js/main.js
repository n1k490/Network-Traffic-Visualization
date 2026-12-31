// Which page to show. The address after # holds the whole state, so the back
// button and shared links work.

import { el, $, keep } from './util.js';
import { api } from './api.js';
import { LOOKS, wear } from './looks.js';
import { HomePage } from './home.js';
import { CapturePage } from './capture.js';
import { ComparePage } from './compare.js';

const root = $('#app');

function parse() {
  const [path, tail] = location.hash.replace(/^#\/?/, '').split('?'), p = path.split('/'), v = new URLSearchParams(tail || ''), num = k => v.has(k) ? Number(v.get(k)) || undefined : undefined;
  if (p[0] === 'c' && p[1]) return { page: 'capture', id: p[1], q: v.get('q') || '', view: v.get('view') || '', by: v.get('by') || '', from: num('from'), to: num('to') };
  if (p[0] === 'compare' && p[2]) return { page: 'compare', a: p[1], b: p[2], q: v.get('q') || '', by: v.get('by') || '', only: v.get('only') || undefined };
  return { page: 'home', with: v.get('with') || '' };
}
function address(s) {
  const v = new URLSearchParams(), put = (k, x) => { if (x !== undefined && x !== '' && x !== null) v.set(k, x); };
  put('q', s.q);
  if (s.page === 'capture') { put('view', s.view); put('by', s.by); put('from', s.from); put('to', s.to); } else { put('by', s.by); put('only', s.only); }
  const t = v.toString();
  return (s.page === 'capture' ? `#/c/${s.id}` : `#/compare/${s.a}/${s.b}`) + (t ? '?' + t : '');
}

const app = {
  me: null,
  go(s) { const h = address(s); if (h === location.hash) route(); else location.hash = h; },
  async signOut() { await api('logout', { method: 'POST' }); location.hash = '#/'; start(); },
};
const pages = {};
let now = null;

async function route() {
  const s = parse(), make = { home: HomePage, capture: CapturePage, compare: ComparePage }[s.page];
  pages[s.page] ||= new make(app);
  if (s.page === 'capture' && pages.capture.s && pages.capture.s.id !== s.id) { pages.capture.close(); pages.capture = new CapturePage(app); }
  const p = pages[s.page];
  if (now !== p) { now?.close(); now = p; root.replaceChildren(p.box); scrollTo(0, 0); }
  document.querySelectorAll('dialog[open]').forEach(d => d.close());
  await p.open(s);
}

function login() {
  now?.close(); now = null;
  for (const k of Object.keys(pages)) delete pages[k];
  wear(LOOKS[keep.get('look', 'threads')] ? keep.get('look', 'threads') : 'threads');
  const pass = el('input', { type: 'password', id: 'password', autocomplete: 'current-password', required: true }), note = el('p', { class: 'problem', role: 'alert' }), go = el('button', { type: 'submit', class: 'btn main big' }, 'Sign in');
  root.replaceChildren(el('main', { class: 'login' }, el('form', { onsubmit: async e => { e.preventDefault(); go.disabled = true; note.textContent = ''; try { await api('login', { method: 'POST', body: { password: pass.value } }); await start(); } catch (err) { note.textContent = err.message; pass.select(); } finally { go.disabled = false; } } },
    el('h1', { class: 'brand' }, 'nakadi'), el('p', {}, 'Who connects to whom, and on which port'), el('label', { for: 'password' }, 'Password'), pass, note, go)));
  pass.focus();
}

async function start() {
  try { app.me = await api('me'); } catch (e) { root.replaceChildren(el('main', { class: 'login' }, el('p', { class: 'problem' }, e.message))); return; }
  if (!app.me.in) { login(); return; }
  await route();
}
document.addEventListener('signedout', () => { if (now) login(); });
addEventListener('hashchange', () => { if (app.me?.in && !$('.login')) route(); });
document.addEventListener('keydown', e => { if (e.key === '/' && !/^(INPUT|TEXTAREA)$/.test(document.activeElement?.tagName) && !$('dialog[open]')) { const f = $('.filter input'); if (f) { e.preventDefault(); f.focus(); } } });
start();
