// The list behind the picture: a narrow one beside it, sorted by port, and a
// full table. Both load more while scrolling.

import { el, int, plural, size, clock, day, lasting, icon } from './util.js';
import { api, query } from './api.js';
import { verdict } from './scene.js';

const STEP = 200;
export const portOf = r => r.port || ['tcp', 'udp', 'sctp', 'udplite'].includes(r.proto) ? `${r.port}/${r.proto}` : r.proto;
const spinner = () => el('div', { class: 'loading', role: 'status' }, 'Loading');

class Feed { // one question, answered page by page
  constructor(box, ask, more) {
    this.box = box; this.ask = ask; this.more = more; this.at = 0; this.stop = new AbortController();
    this.end = el('div', { class: 'feed-end' }, spinner());
    this.eye = new IntersectionObserver(e => { if (e.some(x => x.isIntersecting)) this.next(); }, { root: box, rootMargin: '600px' });
  }
  start() { this.box.append(this.end); this.eye.observe(this.end); return this.next(); }
  async next() {
    if (this.busy || this.done) return;
    this.busy = true;
    try {
      const r = await this.ask(this.at, this.stop.signal);
      if (this.stop.signal.aborted) return;
      this.at += r.rows.length;
      const total = r.total ?? r.sum.rows;
      this.more(r, this.end);
      if (this.at >= total || !r.rows.length) { this.done = true; this.eye.disconnect(); this.end.remove(); }
    } catch (e) {
      if (e.name === 'AbortError') return;
      this.done = true; this.eye.disconnect();
      this.end.replaceChildren(el('p', { class: 'problem' }, e.message));
    } finally { this.busy = false; }
    if (!this.done && this.end.isConnected && this.end.getBoundingClientRect().top < this.box.getBoundingClientRect().bottom + 600) this.next();
  }
  close() { this.stop.abort(); this.eye.disconnect(); }
}

const who = (addr, name, hosts) => [el('b', { class: 'addr' }, addr), (name || hosts) && el('span', { class: 'name' }, [name, hosts && plural(hosts, 'host')].filter(Boolean).join(', '))];

// ---- beside the picture

export class SideList {
  constructor(on) {
    this.on = on;
    this.body = el('div', { class: 'side-body', tabindex: -1 });
    this.head = el('div', { class: 'side-head' });
    this.box = el('aside', { class: 'side', 'aria-label': 'List of connections' }, this.head, this.body);
  }

  show({ id, q, range, by, graph, paint, look }) {
    this.feed?.close();
    const focus = graph.focus, one = focus?.dir === 'in' && graph.dst.length === 1, out = focus?.dir === 'out';
    const count = one ? plural(graph.totals.srcs, 'source') : out ? plural(graph.totals.dsts, 'destination') : plural(graph.totals.paths, 'path');
    const seg = (val, text) => el('button', { type: 'button', 'aria-pressed': String((by === 'net') === (val === 'net')), onclick: () => this.on.by(val) }, text);
    this.head.replaceChildren(
      el('h2', {}, one ? 'Who connects, by port' : out ? 'Where it connects, by port' : 'Connections, by port'),
      el('div', { class: 'side-tools' }, el('div', { class: 'seg small', role: 'group', 'aria-label': 'List by' }, seg('ip', 'Addresses'), seg('net', 'Networks')), el('button', { class: 'btn quiet small', type: 'button', onclick: () => this.on.full() }, 'Full list')));
    this.body.replaceChildren();
    this.body.scrollTop = 0;
    const byPort = new Map(graph.facets.map(p => [p.id, p]));
    let section = null, port = null, first = true;
    this.feed = new Feed(this.body, (offset, signal) => api(`captures/${id}/rows${query({ q, ...range, mode: by === 'net' ? 'net' : 'ip', sort: 'port', offset, limit: STEP })}`, { signal }), (r, end) => {
      if (first) {
        first = false;
        if (r.sum.rows === 1 && r.rows[0]) { this.detail(r.rows[0], { id, q, range, by }); return; }
      }
      for (const row of r.rows) {
        const p = portOf(row);
        if (p !== port) {
          port = p;
          const f = byPort.get(p), color = paint.color(look, f || { id: p, cat: row.cat, kind: 'port' });
          section = el('ul', { class: 'side-list' });
          const n = f && one ? plural(f.srcs, 'source') : f ? plural(f.conns, 'connection') : '';
          end.before(el('h3', {}, el('button', { type: 'button', class: 'port-head', onclick: () => this.on.port(p), title: `Show only port ${p}` },
            el('span', { class: 'swatch' + (row.st === 'open' || f?.st === 'open' ? '' : ' hollow'), css: { '--c': color } }), el('b', {}, p), el('span', {}, row.app || ''), el('span', { class: 'count' }, n))), section);
        }
        const v = verdict(row.st), main = one ? who(row.src, row.srcName, row.srcHosts) : out ? who(row.dst, row.dstName, row.dstHosts) : [el('b', { class: 'addr' }, row.src), el('span', { class: 'to' }, 'to'), el('b', { class: 'addr' }, row.dst)];
        section.append(el('li', {}, el('button', { type: 'button', class: 'side-row', onclick: () => this.on.row(row, one ? 'src' : out ? 'dst' : 'both'), onpointerenter: () => this.on.point(row, p), onpointerleave: () => this.on.point(null), onfocus: () => this.on.point(row, p), onblur: () => this.on.point(null) }, el('span', { class: 'who' }, main), v ? el('span', { class: 'bad' }, v) : el('span', { class: 'amount' }, size(row.up + row.dn)))));
      }
      if (this.feed.at + r.rows.length >= r.sum.rows || r.rows.length === 0) this.tail(r.sum, end);
    });
    this.count = count;
    return this.feed.start();
  }

  tail(sum, end) {
    if (!sum.rows && !sum.hidden) end.before(el('p', { class: 'nothing' }, 'Nothing matches this filter.'));
    if (sum.hidden) end.before(el('p', { class: 'nothing' }, `${plural(sum.hidden, 'more path')} led to ports that never answered. `, el('button', { type: 'button', class: 'link-btn', onclick: () => this.on.failed() }, 'Show them')));
  }

  // one source, one destination, one port
  async detail(r, { id, q, range }) {
    const put = (k, v) => v ? [el('dt', {}, k), el('dd', {}, v)] : null, v = verdict(r.st);
    const d = el('dl', { class: 'facts' }, put('From', [r.src, r.srcName].filter(Boolean).join(', ')), put('To', [r.dst, r.dstName].filter(Boolean).join(', ')), put('Port', `${portOf(r)} ${r.app || ''}`), put('Result', v || 'open'),
      put('Server software', r.ver), put('Asked for', (r.asked || []).join(', ')), put('Connections', int(r.conns) + (r.failed ? `, ${int(r.failed)} without success` : '')), put('From source', size(r.up)), put('From destination', size(r.dn)), put('Packets', int(r.pkts) + (r.retr ? `, ${int(r.retr)} sent again` : '')),
      put('Round trip', r.rtt ? `${(r.rtt / 1000).toFixed(r.rtt < 10000 ? 2 : 0)} ms` : ''), put('First seen', `${day(r.first)} ${clock(r.first, true)}`), put('Last seen', `${day(r.last)} ${clock(r.last, true)}`), put('Inside', r.tun), r.guess && put('Direction', 'The capture began in the middle, so the direction is inferred from the port.'));
    this.head.replaceChildren(el('h2', {}, 'This connection'));
    this.body.replaceChildren(d);
    const at = this.feed;
    try {
      const c = await api(`captures/${id}/connections${query({ q, ...range, limit: 500 })}`);
      if (this.feed !== at || !c.conns.length) return;
      this.body.append(el('h3', { class: 'plain' }, c.total > c.conns.length ? `First ${int(c.conns.length)} of ${int(c.total)} connections` : plural(c.total, 'connection')), el('table', { class: 'conns' }, el('thead', {}, el('tr', {}, el('th', { scope: 'col' }, 'Start'), el('th', { scope: 'col', class: 'n' }, 'From port'), el('th', { scope: 'col', class: 'n' }, 'Lasted'), el('th', { scope: 'col', class: 'n' }, 'Traffic'))),
        el('tbody', {}, c.conns.map(x => el('tr', {}, el('td', {}, clock(x.first, true)), el('td', { class: 'n' }, x.sport || ''), el('td', { class: 'n' }, lasting(x.last - x.first)), el('td', { class: 'n' }, verdict(x.st === 'no reply' ? 'silent' : x.st) ? el('span', { class: 'bad' }, x.st) : size(x.up + x.dn)))))));
      if (!c.complete) this.body.append(el('p', { class: 'nothing' }, 'The capture holds more connections than are kept one by one. The totals above are complete.'));
    } catch (e) { if (this.feed === at) this.body.append(el('p', { class: 'problem' }, e.message)); }
  }
}

// ---- the full table

const COLS = [
  ['src', 'Source', 'src'], ['dst', 'Destination', 'dst'], ['port', 'Port', 'port'], ['app', 'Service', 'app'], ['st', 'Result', 'status'], ['conns', 'Connections', 'conns', 1],
  ['up', 'From source', 'up', 1], ['dn', 'From destination', 'dn', 1], ['first', 'First seen', 'first'], ['last', 'Last seen', 'last'], ['asked', 'Asked for', ''], ['ver', 'Server software', ''],
];

export class Table {
  constructor(on) {
    this.on = on;
    this.body = el('div', { class: 'table-wrap', tabindex: 0, role: 'region', 'aria-label': 'Full list' });
    this.head = el('div', { class: 'table-head' });
    this.box = el('section', { class: 'table-page' }, this.head, this.body);
    this.sort = { key: 'port', desc: false };
    this.closed = false;
  }

  show(o) {
    if (o) { if (o.id !== this.o?.id || o.q !== this.o?.q) this.closed = false; this.o = o; }
    const { id, q, range, by, graph, paint, look } = this.o, focus = graph.focus;
    this.feed?.close();
    const skip = focus ? (focus.dir === 'in' && graph.dst.length === 1 ? 'dst' : focus.dir === 'out' ? 'src' : '') : '', cols = COLS.filter(c => c[0] !== skip), oneDay = day(graph.cap.first) === day(graph.cap.last);
    const head = el('tr', {}, cols.map(([k, text, sort, num]) => el('th', { scope: 'col', class: (num ? 'n ' : '') + 'c-' + k, 'aria-sort': this.sort.key === sort ? (this.sort.desc ? 'descending' : 'ascending') : null },
      sort ? el('button', { type: 'button', onclick: () => { this.sort = { key: sort, desc: this.sort.key === sort ? !this.sort.desc : !!num }; this.show(); } }, text, this.sort.key === sort && icon(this.sort.desc ? 'down' : 'up', 14)) : text)));
    const rows = el('tbody'), table = el('table', { class: 'full' }, el('thead', {}, head), rows), info = el('p', { class: 'table-sum', role: 'status' });
    const seg = (val, text) => el('button', { type: 'button', 'aria-pressed': String((by === 'net') === (val === 'net')), onclick: () => this.on.by(val) }, text);
    this.head.replaceChildren(info, el('div', { class: 'seg small', role: 'group', 'aria-label': 'List by' }, seg('ip', 'Addresses'), seg('net', 'Networks')));
    this.body.replaceChildren(table);
    const time = ms => oneDay ? clock(ms, true) : `${day(ms)} ${clock(ms)}`;
    const host = (side, addr, name, hosts) => el('button', { type: 'button', class: 'cell-btn', title: side === 'dst' ? `Who connects to ${addr}` : `Where ${addr} connects to`, onclick: () => this.on.host(side, addr) }, who(addr, name, hosts));
    let first = true;
    this.feed = new Feed(this.body, (offset, signal) => api(`captures/${id}/rows${query({ q, ...range, mode: by === 'net' ? 'net' : 'ip', sort: this.sort.key, desc: this.sort.desc, closed: this.closed, offset, limit: STEP })}`, { signal }), r => {
      if (first) {
        first = false;
        info.replaceChildren(`${plural(r.sum.rows, 'path')}, ${plural(r.sum.conns, 'connection')}, ${size(r.sum.up + r.sum.dn)}`);
        if (r.sum.hidden) info.append(' ', el('button', { type: 'button', class: 'link-btn', onclick: () => { this.closed = true; this.show(); } }, `Add ${plural(r.sum.hidden, 'path')} to ports that never answered`));
        if (!r.sum.rows) this.body.append(el('p', { class: 'nothing' }, 'Nothing matches this filter.'));
      }
      for (const x of r.rows) {
        const p = portOf(x), v = verdict(x.st), cell = {
          src: () => host('src', x.src, x.srcName, x.srcHosts), dst: () => host('dst', x.dst, x.dstName, x.dstHosts),
          port: () => el('button', { type: 'button', class: 'cell-btn', title: `Show only port ${p}`, onclick: () => this.on.port(p) }, el('span', { class: 'swatch' + (v ? ' hollow' : ''), css: { '--c': paint.color(look, graph.facets.find(f => f.id === p) || { id: p, cat: x.cat, kind: 'port' }) } }), el('b', {}, p)),
          app: () => x.app || '', ver: () => x.ver || '', st: () => v ? el('span', { class: 'bad' }, v) : x.guess ? el('span', { title: 'The capture began in the middle of this connection, so its direction is inferred.' }, 'open, direction inferred') : 'open',
          conns: () => int(x.conns), up: () => size(x.up), dn: () => size(x.dn), first: () => time(x.first), last: () => time(x.last), asked: () => (x.asked || []).join(', '),
        };
        rows.append(el('tr', {}, cols.map(([k, , , num]) => el('td', { class: (num ? 'n ' : '') + 'c-' + k }, cell[k]()))));
      }
    });
    return this.feed.start();
  }
  order() { return { sort: this.sort.key, desc: this.sort.desc, closed: this.closed }; }
}
