// One capture: the picture, what it is about, the list, and the time.

import { el, icon, int, plural, size, when, clock, debounce, keep } from './util.js';
import { api, query } from './api.js';
import { LOOKS, PICTURES, Paint, ready, wear } from './looks.js';
import { Picture, roomFor } from './picture.js';
import { Every, portsFor } from './every.js';
import { Timeline } from './timeline.js';
import { SideList, Table } from './list.js';
import { exportDialog, namesDialog, warningsDialog, aboutDialog, toast } from './dialogs.js';
import * as F from './filter.js';

export class CapturePage {
  constructor(app) {
    this.app = app;
    this.paint = new Paint();
    this.picture = new Picture({ pickMark: (...a) => this.pickMark(...a), pickLink: l => this.pickLink(l) });
    this.time = new Timeline({ pickRange: r => this.go({ from: r?.from, to: r?.to }), moment: t => { if (this.s?.view === 'every') this.every.moment(t); else if (this.picture.v) this.picture.moment(t); } });
    this.side = new SideList({ by: v => this.go({ by: v === 'net' ? 'net' : '' }), full: () => this.go({ view: 'list' }), port: p => this.port(p), row: (r, end) => this.row(r, end), point: (r, p) => this.picture.point(r, p), failed: () => this.go({ q: F.put(this.s.q, 'result', 'failed') }) });
    this.table = new Table({ by: v => this.go({ by: v === 'net' ? 'net' : '' }), port: p => this.port(p), host: (side, a) => this.go({ q: F.put(this.s.q, side, a) }) });
    this.every = new Every({
      ip: (x, host, out) => this.go({ q: F.put(F.put(this.s.q, out ? 'src' : 'dst', host.q), out ? 'dst' : 'src', x.a), view: this.look }), // one address: the picture and its connections
      net: (n, host, out) => this.go({ q: F.put(F.put(this.s.q, out ? 'src' : 'dst', host.q), out ? 'dst' : 'src', n.q) }),
      port: (p, host, many) => { const q = many ? F.put(this.s.q, 'dst', host.q) : this.s.q; if (p.kind === 'more') this.go({ q, view: 'list' }); else this.go({ q: p.kind === 'closed' ? F.put(q, 'result', 'failed') : !many && F.samePort(F.get(q, 'port'), p.q) ? F.drop(q, 'port') : F.put(q, 'port', p.q) }); },
      host: (n, out) => { const side = out ? 'src' : 'dst'; this.go({ q: F.get(this.s.q, side) === n.q ? F.drop(this.s.q, side) : F.put(this.s.q, side, n.q) }); },
      list: () => this.go({ view: 'list' }),
    });
    this.build();
    this.resize = debounce(() => { if (!this.graph || !this.box.isConnected) return; if (this.s.view === 'every' && this.every.box.isConnected && this.everyPorts === portsFor(this.stage.clientHeight)) { this.every.draw(); this.sized = [this.stage.clientWidth, this.stage.clientHeight]; } else this.load(true); }, 160);
    this.watch = new ResizeObserver(() => { const w = this.stage.clientWidth, h = this.stage.clientHeight; if (this.sized && (Math.abs(w - this.sized[0]) > 3 || Math.abs(h - this.sized[1]) > 3)) this.resize(); });
    this.watch.observe(this.stage);
  }

  build() {
    this.name = el('button', { type: 'button', class: 'cap-name', title: 'About this capture', onclick: () => this.about() });
    this.input = el('input', { type: 'text', role: 'combobox', 'aria-expanded': 'false', 'aria-controls': 'hints', 'aria-autocomplete': 'list', 'aria-label': 'Filter', placeholder: 'Filter: 10.20.30.40 port:443', autocomplete: 'off', spellcheck: 'false' });
    this.hints = el('ul', { id: 'hints', class: 'hints', role: 'listbox', hidden: true });
    this.form = el('form', { class: 'filter', role: 'search' }, icon('search'), this.input, el('button', { type: 'button', class: 'clear', 'aria-label': 'Clear the filter', hidden: true, onclick: () => this.go({ q: '' }) }, icon('close', 16)), this.hints);
    this.wireFilter();
    const seg = (id, text) => el('button', { type: 'button', 'data-view': id, title: { every: 'Every address by itself', list: 'The same as a table' }[id] || `${text}, a picture`, 'aria-label': text, onclick: () => this.go({ view: id }) }, icon(id), el('span', {}, text));
    this.views = el('div', { class: 'seg views', role: 'group', 'aria-label': 'View' }, PICTURES.map(p => seg(p, LOOKS[p].title)), seg('every', 'Every IP'), seg('list', 'List'));
    this.warn = el('button', { type: 'button', class: 'btn warn', hidden: true, onclick: () => warningsDialog(this.found, this.graph.cap, q => this.go({ q, view: undefined, from: undefined, to: undefined })) });
    const more = el('button', { type: 'button', class: 'btn square quiet', 'aria-label': 'More', popovertarget: 'more' }, icon('more')), place = () => { const r = more.getBoundingClientRect(); menu.style.top = r.bottom + 6 + 'px'; menu.style.right = document.documentElement.clientWidth - r.right + 'px'; };
    const item = (text, act) => el('button', { type: 'button', role: 'menuitem', onclick: () => { menu.hidePopover?.(); act(); } }, text);
    const menu = el('div', { id: 'more', popover: 'auto', class: 'menu', role: 'menu', onbeforetoggle: place }, item('Names for addresses', () => namesDialog(() => this.load())), item('About this capture', () => this.about()), item('Compare with another capture', () => { location.hash = '#/?with=' + this.s.id; }), item('All captures', () => { location.hash = '#/'; }));
    this.bar = el('header', { class: 'bar' }, el('a', { class: 'brand', href: '#/', 'aria-label': 'nakadi, all captures' }, 'nakadi'), this.name, this.form, this.views, el('div', { class: 'bar-end' }, this.warn, el('button', { type: 'button', class: 'btn main', onclick: () => this.export() }, 'Export'), more, menu));
    this.topic = el('section', { class: 'topic', 'aria-live': 'polite' });
    this.stage = el('div', { class: 'stage' });
    this.main = el('main', { class: 'capture' }, this.stage, this.side.box);
    this.box = el('div', { class: 'page' }, this.bar, this.topic, this.main, this.time.box);
  }

  go(change) {
    const s = { ...this.s, ...change };
    if ('view' in change) { if (change.view === undefined) s.view = this.s.view; else keep.set('look', PICTURES.includes(change.view) ? change.view : this.look); } // the list and Every IP wear the last picture's colours
    this.app.go(s);
  }
  port(p) { this.go({ q: F.samePort(F.get(this.s.q, 'port'), p) ? F.drop(this.s.q, 'port') : F.put(this.s.q, 'port', p) }); }
  row(r, end) { let q = this.s.q; if (end !== 'dst') q = F.put(q, 'src', r.src); if (end !== 'src') q = F.put(q, 'dst', r.dst); if (end === 'both') q = F.put(q, 'port', r.port ? `${r.port}/${r.proto}` : r.proto); this.go({ q }); }

  pickMark(side, n, m, e, rect) {
    let q = this.s.q;
    if (side === 'port') {
      if (m.host?.q) q = F.put(q, 'dst', m.host.q);
      if (m.only) q = F.put(q, 'port', m.only);
      else if (n.kind === 'closed') q = F.put(q, 'result', 'failed');
      else if (n.kind === 'more' || m.links && this.picture.sc.links.some((l, i) => m.links.includes(i) && l.p !== m.i)) { this.go({ q, view: 'list' }); return; }
      else if (F.samePort(F.get(q, 'port'), n.q) && !m.host) q = F.drop(q, 'port');
      else q = F.put(q, 'port', n.q);
    } else {
      if (!n.q) { this.go({ view: 'list' }); return; } // "others": too many to draw
      if (F.get(q, side) === n.q) { const back = F.drop(q, side); if (this.graph.focus && back !== q) q = back; }
      else { q = F.put(q, side, n.q); this.from = rect; }
    }
    this.go({ q });
  }
  pickLink(l) {
    const sc = this.picture.sc, a = sc.src[l.s], b = sc.dst[l.d], p = sc.ports[l.p];
    let q = this.s.q;
    if (a.q) q = F.put(q, 'src', a.q);
    if (b.q) q = F.put(q, 'dst', b.q);
    if (p.q) q = F.put(q, 'port', p.q);
    this.go({ q });
  }

  // ---- showing a state

  async open(s) {
    const other = !this.s || this.s.id !== s.id;
    this.s = s;
    this.look = PICTURES.includes(s.view) ? s.view : keep.get('look', 'threads');
    if (!LOOKS[this.look]) this.look = 'threads';
    wear(this.look);
    if (other) { this.graph = null; this.found = []; this.info = null; this.stage.replaceChildren(this.wait('Opening the capture')); }
    if (document.activeElement !== this.input) this.input.value = s.q || '';
    this.form.querySelector('.clear').hidden = !s.q;
    this.views.querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.view === (['list', 'every'].includes(s.view) ? s.view : this.look))));
    await this.load();
  }

  wait(text, part) { return el('div', { class: 'wait', role: 'status' }, el('p', {}, text), el('progress', part === undefined ? {} : { max: 1, value: part })); }

  guess() { const q = this.s.q || '', one = v => v && !v.includes('/') && !v.includes(',') && !['internet', 'private', 'multicast', 'public', 'local', 'broadcast'].includes(v); return one(F.get(q, 'dst')) ? 'in' : one(F.get(q, 'src')) ? 'out' : ''; }

  async load(redraw) {
    this.stop?.abort();
    const stop = this.stop = new AbortController(), s = this.s, list = s.view === 'list', every = s.view === 'every', focus = this.guess();
    const showSide = !list && !every && (focus || keep.get('side', false));
    this.box.classList.toggle('with-side', !!showSide);
    this.box.classList.toggle('as-list', list);
    const slow = setTimeout(() => this.stage.classList.add('busy'), 220);
    const range = s.to ? { from: s.from || 0, to: s.to } : {};
    try {
      const area = () => [Math.max(this.stage.clientWidth, 840), Math.max(this.stage.clientHeight, 480)];
      const ask = fit => api(`captures/${s.id}/graph${query({ q: s.q, ...range, mode: s.by === 'net' ? 'net' : 'auto', ...fit })}`, { signal: stop.signal });
      let [W, H] = area(), fit = roomFor(this.look, W, H, focus), r = await ask(fit);
      if (stop.signal.aborted) return;
      if (r.wait) { this.follow(); return; }
      const g = r.graph;
      g.cap = r.capture;
      const fresh = !this.graph;
      this.graph = g;
      if (fresh) { document.title = `${g.cap.name} - nakadi`; api(`captures/${s.id}/findings`).then(f => { this.found = f; this.showWarn(); this.time.found = f; this.time.draw(); }, () => {}); }
      this.showName(); this.showTopic();
      this.time.show(g.time, g.cap, s.to ? { from: s.from || 0, to: s.to } : null, this.found);
      const o = { id: s.id, q: s.q, range, by: s.by, graph: g, paint: this.paint, look: this.look };
      [W, H] = area(); // the lines above may have changed the space that is left
      const again = roomFor(this.look, W, H, focus);
      if (!list && !every && JSON.stringify(again) !== JSON.stringify(fit)) {
        r = await ask(again);
        if (stop.signal.aborted) return;
        Object.assign(g, r.graph);
      }
      if (every) {
        this.side.feed?.close(); this.table.feed?.close();
        if (!g.links.length) this.stage.replaceChildren(this.empty()); else {
          const ports = this.everyPorts = portsFor(this.stage.clientHeight);
          const [all] = await Promise.all([api(`captures/${s.id}/every${query({ q: s.q, ...range, ports })}`, { signal: stop.signal }), ready(this.look)]);
          if (stop.signal.aborted) return;
          if (this.every.box.parentNode !== this.stage) this.stage.replaceChildren(this.every.box);
          this.every.show(all, this.look, this.paint, s.q || '', [s.id, s.q, s.from, s.to].join());
        }
      } else if (list) { this.stage.replaceChildren(this.table.box); this.table.show(o); this.side.feed?.close(); } else {
        this.table.feed?.close();
        if (!g.links.length) { this.stage.replaceChildren(this.empty()); this.picture.root = null; } else {
          if (this.picture.box.parentNode !== this.stage) this.stage.replaceChildren(this.picture.box);
          await this.picture.show(g, this.look, W, H, this.paint, this.from);
          if (stop.signal.aborted) return;
        }
        if (showSide) { if (!redraw) this.side.show(o); } else this.side.feed?.close();
      }
      this.sized = [this.stage.clientWidth, this.stage.clientHeight];
      this.from = null;
    } catch (e) {
      if (e.name === 'AbortError') return;
      if (e.status === 409) { this.follow(); return; }
      if (e.status === 401) return;
      if (e.status === 400 && this.graph) { toast(e.message, true); this.stage.replaceChildren(this.problem(e.message)); return; }
      this.stage.replaceChildren(this.problem(e.message));
    } finally { clearTimeout(slow); if (this.stop === stop) this.stage.classList.remove('busy'); }
  }

  problem(text) { return el('div', { class: 'wait' }, el('p', { class: 'problem' }, text), el('div', { class: 'row' }, this.s.q && el('button', { type: 'button', class: 'btn', onclick: () => this.go({ q: '', from: undefined, to: undefined }) }, 'Show everything'), el('a', { class: 'btn quiet', href: '#/' }, 'All captures'))); }
  empty() { return el('div', { class: 'wait' }, el('p', {}, this.s.to ? 'Nothing matches this filter in the chosen time.' : 'Nothing matches this filter.'), el('div', { class: 'row' }, this.s.to && el('button', { type: 'button', class: 'btn', onclick: () => this.go({ from: undefined, to: undefined }) }, 'Whole capture'), el('button', { type: 'button', class: 'btn', onclick: () => this.go({ q: '' }) }, 'Clear the filter'))); }

  async follow() { // the analysis is still running, or it failed
    const id = this.s.id;
    for (;;) {
      if (!this.box.isConnected || this.s.id !== id) return;
      let i;
      try { i = await api('captures/' + id); } catch (e) { this.stage.replaceChildren(this.problem(e.message)); return; }
      if (i.state === 'ready') { this.load(); return; }
      if (i.state === 'failed') { this.stage.replaceChildren(this.problem(i.error.charAt(0).toUpperCase() + i.error.slice(1) + '.')); return; }
      this.stage.replaceChildren(this.wait(i.state === 'waiting' ? `${i.name} waits for its turn` : `Reading ${i.name}, ${Math.round(i.progress * 100)}%`, i.state === 'waiting' ? undefined : i.progress));
      await new Promise(r => setTimeout(r, 500));
    }
  }

  showName() { const c = this.graph.cap; this.name.replaceChildren(el('b', {}, c.name), el('span', {}, `${size(c.size)}, ${when(c.first, c.last)}`)); }
  showWarn() {
    const n = this.found.filter(f => f.level !== 'notice').length;
    this.warn.hidden = !this.found.length;
    this.warn.classList.toggle('is-bad', this.found.some(f => f.level === 'alert'));
    this.warn.textContent = n ? plural(n, 'warning') : plural(this.found.length, 'note');
  }

  heading() {
    const g = this.graph, f = g.focus, q = this.s.q || '';
    if (!f) return 'Who connects to whom';
    const a = f.own ? f.name : f.addr;
    if (f.dir === 'in') { const s = F.get(q, 'src'); return s && g.src.length === 1 && g.src[0].kind === 'host' ? `${g.src[0].addr} to ${a}` : `Who connects to ${a}`; }
    return `Where ${a} connects to`;
  }
  facts() {
    const t = this.graph.totals, f = this.graph.focus, ports = t.ports;
    const open = this.graph.ports.reduce((a, p) => a + (p.kind === 'closed' ? 0 : p.count), 0), tail = `${plural(t.conns, 'connection')}, ${size(t.up + t.dn)}`;
    if (f?.dir === 'in') return `${plural(t.srcs, 'source')} on ${plural(open || ports, 'port')}, ${tail}`;
    if (f?.dir === 'out') return `${plural(t.dsts, 'destination')} on ${plural(open || ports, 'port')}, ${tail}`;
    return `${plural(t.srcs, 'source')} to ${plural(t.dsts, 'destination')} on ${plural(open || ports, 'port')}, ${tail}`;
  }

  showTopic() {
    const g = this.graph, f = g.focus, q = this.s.q || '', c = g.cap, port = F.get(q, 'port').split(',').filter(Boolean);
    const top = el('div', { class: 'topic-top' });
    top.append(el('div', { class: 'topic-title' }, q && el('button', { type: 'button', class: 'btn square quiet', 'aria-label': 'All hosts', title: 'All hosts', onclick: () => this.go({ q: '' }) }, icon('back')), el('h1', {}, this.heading())));
    if (f) {
      const sub = [f.own ? f.addr : f.name, f.here && 'captured here'].filter(Boolean).join(', ');
      if (sub) top.append(el('span', { class: 'topic-name' }, sub));
      const turn = to => { if (f.dir !== to) this.go({ q: F.put(['src', 'dst', 'port'].reduce(F.drop, q), to === 'in' ? 'dst' : 'src', f.addr) }); };
      if (f.in && f.out) top.append(el('div', { class: 'seg', role: 'group', 'aria-label': 'Direction' }, el('button', { type: 'button', 'aria-pressed': String(f.dir === 'in'), onclick: () => turn('in') }, `Incoming ${int(f.in)}`), el('button', { type: 'button', 'aria-pressed': String(f.dir === 'out'), onclick: () => turn('out') }, `Outgoing ${int(f.out)}`)));
    } else if (c.on && !q) top.append(el('button', { type: 'button', class: 'btn', onclick: () => this.go({ q: `dst:${c.on}` }) }, `Only ${c.on}, where it was captured`));
    top.append(el('span', { class: 'topic-facts' }, this.facts()));
    if (!['list', 'every'].includes(this.s.view) && !this.guess()) { const on = keep.get('side', false); top.append(el('button', { type: 'button', class: 'btn quiet', 'aria-pressed': String(on), onclick: () => { keep.set('side', !on); this.load(); } }, on ? 'Hide list' : 'Show list')); }

    const row = el('div', { class: 'chips', role: 'group', 'aria-label': 'Ports' }), focusKey = f ? (f.dir === 'in' ? 'dst' : 'src') : '';
    const others = F.terms(q).filter(t => t.key !== 'port' && !(t.key === focusKey && !t.neg));
    for (const t of others) row.append(el('button', { type: 'button', class: 'chip term', title: 'Remove this condition', onclick: () => this.go({ q: F.without(q, t.tok) }) }, F.say(t), icon('close', 14)));
    const all = [...g.facets].sort((a, b) => (a.kind === 'proto') - (b.kind === 'proto') || a.port - b.port), known = new Set(all.map(p => p.id)), rank = [...g.facets].map(p => p.id);
    const picked = new Set(all.filter(p => port.some(x => F.samePort(x, p.id))).map(p => p.id)), odd = port.filter(x => !all.some(p => F.samePort(x, p.id))), show = new Set([...rank.slice(0, this.allPorts ? 60 : 9), ...picked]);
    const choose = (id, also) => { // one port instead of the others, or one more
      const now = [...picked, ...odd], next = also ? (now.includes(id) ? now.filter(x => x !== id) : [...now, id]) : now.length === 1 && now[0] === id ? [] : [id];
      this.go({ q: F.put(q, 'port', next.join(',')) });
    };
    if (all.length > 1 || port.length) {
      row.append(el('button', { type: 'button', class: 'chip', 'aria-pressed': String(!port.length), onclick: () => this.go({ q: F.drop(q, 'port') }) }, 'All ports'));
      for (const p of all) if (show.has(p.id)) row.append(el('button', { type: 'button', class: 'chip', 'data-port': p.id, 'aria-pressed': String(picked.has(p.id)), title: `${plural(p.srcs, 'source')}. Hold Ctrl to pick several ports.`, onclick: e => choose(p.id, e.ctrlKey || e.metaKey || e.shiftKey) },
        el('span', { class: 'swatch' + (p.st === 'open' ? '' : ' hollow'), css: { '--c': this.paint.color(this.look, p) } }), el('b', {}, p.kind === 'proto' ? p.app || p.proto : p.proto === 'tcp' ? p.port : `${p.port}/${p.proto}`), p.kind === 'proto' ? '' : p.app || '', el('span', { class: 'count' }, int(p.srcs))));
      for (const p of odd) row.append(el('button', { type: 'button', class: 'chip', 'aria-pressed': 'true', onclick: () => choose(p, true) }, el('b', {}, p)));
      const left = all.length + g.others - [...show].filter(x => known.has(x)).length;
      if (this.allPorts && g.others) row.append(el('span', { class: 'chips-note' }, `${int(g.others)} more are in the list`));
      if (left > 0 || this.allPorts) row.append(this.moreChip(this.allPorts ? 'Fewer' : `${int(left)} more`, left));
      if (g.closed && !F.get(q, 'result')) row.append(el('button', { type: 'button', class: 'chip more', title: 'Ports that never answered', onclick: () => this.go({ q: F.put(F.drop(q, 'port'), 'result', 'failed') }) }, plural(g.closed, 'closed port')));
    }
    this.topic.replaceChildren(top, row);
    if (!this.allPorts) { // one line of chips; the others are one click away
      const more = row.querySelector('[data-more]'), one = row.firstChild, spare = [...row.querySelectorAll('[data-port][aria-pressed=false]')];
      let hidden = more ? Number(more.dataset.more) : 0;
      while (spare.length > 1 && one && row.lastChild.offsetTop > one.offsetTop + 6) {
        spare.pop().remove(); hidden++;
        const text = `${int(hidden)} more`, b = row.querySelector('[data-more]');
        if (b) b.textContent = text; else row.querySelector('.chip:last-of-type').before(this.moreChip(text, hidden));
      }
    }
  }
  moreChip(text, n) { return el('button', { type: 'button', class: 'chip more', 'data-more': n, onclick: () => { this.allPorts = !this.allPorts; this.showTopic(); this.resize(); } }, text); }

  // ---- the filter field

  wireFilter() {
    let at = -1, list = [], stop = null;
    const close = () => { this.hints.hidden = true; this.input.setAttribute('aria-expanded', 'false'); at = -1; };
    const mark = () => [...this.hints.children].forEach((x, i) => { x.setAttribute('aria-selected', String(i === at)); if (i === at) this.input.setAttribute('aria-activedescendant', x.id); });
    const lastWord = () => { const v = this.input.value, i = Math.max(v.lastIndexOf(' '), -1); return [v.slice(0, i + 1), v.slice(i + 1)]; };
    const take = h => { const [head] = lastWord(), t = F.terms(h.q)[0]; const q = F.put(head.trim(), t.key, t.val); close(); this.input.blur(); this.input.value = q; this.go({ q }); };
    const ask = debounce(async () => {
      const [, word] = lastWord();
      stop?.abort(); stop = new AbortController();
      if (!word || !this.s) { close(); return; }
      try { list = await api(`captures/${this.s.id}/suggest${query({ text: word })}`, { signal: stop.signal }); } catch { return; }
      if (document.activeElement !== this.input || !list.length) { close(); return; }
      this.hints.replaceChildren(...list.map((h, i) => el('li', { id: 'hint' + i, role: 'option', 'aria-selected': 'false', onpointerdown: e => { e.preventDefault(); take(h); } }, el('b', {}, h.title), el('span', {}, h.text))));
      this.hints.hidden = false; this.input.setAttribute('aria-expanded', 'true'); at = -1;
    }, 90);
    this.input.addEventListener('input', ask);
    this.input.addEventListener('focus', () => { if (this.input.value) this.input.select(); });
    this.input.addEventListener('blur', () => { close(); });
    this.input.addEventListener('keydown', e => {
      if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && !this.hints.hidden) { e.preventDefault(); at = (at + (e.key === 'ArrowDown' ? 1 : -1) + list.length + (at < 0 && e.key === 'ArrowUp' ? 1 : 0)) % list.length; mark(); }
      else if (e.key === 'Escape') { if (this.hints.hidden) this.input.value = this.s.q || ''; close(); }
    });
    this.form.addEventListener('submit', async e => {
      e.preventDefault();
      if (at >= 0) { take(list[at]); return; }
      const v = this.input.value.trim(), t = F.terms(v);
      close();
      if (t.length === 1 && !t[0].key && !t[0].neg) { // a bare address: show who connects to it, or where it connects
        try { const h = (await api(`captures/${this.s.id}/suggest${query({ text: v })}`)).find(x => x.kind !== 'net' && x.title === v); if (h) { this.input.blur(); this.input.value = h.q; this.go({ q: h.q }); return; } } catch { /* use the words */ }
      }
      this.input.blur();
      this.go({ q: v });
    });
  }

  // ---- windows

  async export() {
    if (!this.graph) return;
    const s = this.s, range = s.to ? { from: s.from || 0, to: s.to } : {};
    exportDialog({ id: s.id, q: s.q || '', range, by: s.by, heading: this.heading(), facts: this.facts() + this.where(), graph: this.graph, name: this.graph.cap.name, order: s.view === 'list' ? this.table.order() : null, getPicture: () => this.drawn() });
  }
  where() { const s = this.s, rest = F.terms(s.q || '').filter(t => !['src', 'dst'].includes(t.key) || this.graph.focus === undefined || (t.key === 'src') === (this.graph.focus.dir === 'in')).map(F.say); return (rest.length ? `. Filter: ${rest.join(', ')}` : '') + (s.to ? `. ${clock(this.time.msAt(s.from || 0))} to ${clock(this.time.msAt(s.to))}` : ''); }
  async drawn() { // the picture, also when the list is on screen
    if (this.s.view === 'every' && this.every.data) return this.every;
    if (this.s.view !== 'list' && this.picture.root) return this.picture;
    if (!this.graph.links.length) throw new Error('There is nothing to draw.');
    const p = new Picture({ pickMark() {}, pickLink() {} }), holder = el('div', { class: 'offscreen' }, p.box), W = 1440, H = 820;
    document.body.append(holder);
    try {
      const s = this.s, r = await api(`captures/${s.id}/graph${query({ q: s.q, ...(s.to ? { from: s.from || 0, to: s.to } : {}), mode: s.by === 'net' ? 'net' : 'auto', ...roomFor(this.look, W, H, this.guess()) })}`);
      await p.show(r.graph, this.look, W, H, this.paint);
      return p;
    } finally { holder.remove(); }
  }
  async about() {
    try { this.info = await api('captures/' + this.s.id); } catch (e) { toast(e.message, true); return; }
    aboutDialog(this.info, { changed: i => { this.graph.cap.name = i.name; this.showName(); }, removed: () => { location.hash = '#/'; } });
  }
  close() { this.stop?.abort(); this.side.feed?.close(); this.table.feed?.close(); this.time.stop(true); }
}
