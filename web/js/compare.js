// Two captures side by side: what is new, what is gone.

import { el, icon, int, plural, size, when, keep } from './util.js';
import { api, query } from './api.js';
import { LOOKS, Paint, wear } from './looks.js';
import { portOf } from './list.js';

export class ComparePage {
  constructor(app) {
    this.app = app;
    this.paint = new Paint();
    this.head = el('section', { class: 'topic' });
    this.body = el('div', { class: 'table-wrap', tabindex: 0, role: 'region', 'aria-label': 'Differences' });
    this.input = el('input', { type: 'text', 'aria-label': 'Filter', placeholder: 'Filter: dst:10.20.30.40  port:443', autocomplete: 'off', spellcheck: 'false' });
    this.box = el('div', { class: 'page' }, el('header', { class: 'bar' }, el('a', { class: 'brand', href: '#/', 'aria-label': 'nakadi, all captures' }, 'nakadi'), el('form', { class: 'filter', role: 'search', onsubmit: e => { e.preventDefault(); this.go({ q: this.input.value.trim() }); } }, icon('search'), this.input), el('div', { class: 'bar-end' }, el('a', { class: 'btn quiet', href: '#/' }, 'All captures'))), this.head, el('main', { class: 'compare' }, this.body));
  }
  go(x) { this.app.go({ ...this.s, ...x }); }
  close() { this.stop?.abort(); }

  async open(s) {
    this.s = s;
    const look = LOOKS[keep.get('look', 'threads')] ? keep.get('look', 'threads') : 'threads';
    wear(look);
    this.input.value = s.q || '';
    document.title = 'Compare - nakadi';
    this.stop?.abort();
    const stop = this.stop = new AbortController(), only = s.only ?? 'new', ask = offset => api(`compare/${s.a}/${s.b}${query({ q: s.q, mode: s.by === 'net' ? 'net' : 'ip', only: only === 'all' ? '' : only, offset, limit: 500 })}`, { signal: stop.signal });
    let r;
    try { r = await ask(0); } catch (e) { if (e.name !== 'AbortError' && e.status !== 401) { this.head.replaceChildren(el('div', { class: 'topic-top' }, el('h1', {}, 'Compare'))); this.body.replaceChildren(el('p', { class: 'problem' }, e.message)); } return; }
    const tab = (key, text, n) => el('button', { type: 'button', 'aria-pressed': String(only === key), onclick: () => this.go({ only: key }) }, `${text} ${int(n)}`);
    const seg = (v, text) => el('button', { type: 'button', 'aria-pressed': String((s.by === 'net') === (v === 'net')), onclick: () => this.go({ by: v === 'net' ? 'net' : '' }) }, text);
    const cap = (c, word) => el('div', { class: 'versus' }, el('span', {}, word), el('a', { href: `#/c/${c.id}` }, c.name), el('span', {}, when(c.first, c.last)));
    this.head.replaceChildren(el('div', { class: 'topic-top' }, el('h1', {}, 'What changed'), cap(r.before, 'from'), cap(r.after, 'to'), el('button', { type: 'button', class: 'btn quiet', onclick: () => this.go({ a: s.b, b: s.a }) }, 'Swap')),
      el('div', { class: 'chips' }, el('div', { class: 'seg', role: 'group', 'aria-label': 'Show' }, tab('new', 'New', r.sum.new), tab('gone', 'Gone', r.sum.gone), tab('same', 'In both', r.sum.same)), el('div', { class: 'seg', role: 'group', 'aria-label': 'List by' }, seg('ip', 'Addresses'), seg('net', 'Networks'))));
    if (!r.rows.length) { this.body.replaceChildren(el('p', { class: 'nothing' }, only === 'new' ? 'The second capture has no connection that was not in the first.' : only === 'gone' ? 'Every connection of the first capture is also in the second.' : 'The captures have nothing in common.')); return; }
    const rows = el('tbody'), more = el('div', { class: 'feed-end' }), who = (a, n, h) => [el('b', { class: 'addr' }, a), (n || h) && el('span', { class: 'name' }, [n, h && plural(h, 'host')].filter(Boolean).join(', '))], bytes = (b, c) => c ? `${size(b)}, ${plural(c, 'connection')}` : '';
    const put = list => { for (const x of list) rows.append(el('tr', {}, el('td', {}, who(x.src, x.srcName, x.srcHosts)), el('td', {}, who(x.dst, x.dstName, x.dstHosts)), el('td', {}, el('span', { class: 'swatch' + (x.st === 'open' ? '' : ' hollow'), css: { '--c': this.paint.color(look, { id: portOf(x), cat: x.cat, kind: 'port' }) } }), el('b', {}, portOf(x)), ' ', x.app || ''), el('td', { class: 'n' }, bytes(x.wasBytes, x.wasConns)), el('td', { class: 'n' }, bytes(x.up + x.dn, x.conns)))); };
    put(r.rows);
    this.body.replaceChildren(el('table', { class: 'full' }, el('thead', {}, el('tr', {}, el('th', { scope: 'col' }, 'Source'), el('th', { scope: 'col' }, 'Destination'), el('th', { scope: 'col' }, 'Port'), el('th', { scope: 'col', class: 'n' }, 'Before'), el('th', { scope: 'col', class: 'n' }, 'After'))), rows), more);
    let at = r.rows.length;
    const next = () => { more.replaceChildren(); if (at < r.total) more.append(el('button', { type: 'button', class: 'btn', onclick: async e => { e.target.disabled = true; try { const x = await ask(at); at += x.rows.length; put(x.rows); next(); } catch { e.target.disabled = false; } } }, `Show ${int(Math.min(500, r.total - at))} more of ${int(r.total - at)}`)); };
    next();
  }
}
