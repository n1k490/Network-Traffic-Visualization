// The start page: drop a file, see what is there, take a new capture.

import { el, svg, icon, int, plural, size, when, r1, keep, clamp, debounce } from './util.js';
import { api, upload } from './api.js';
import { LOOKS, wear } from './looks.js';
import { namesDialog, sure, toast, copyButton } from './dialogs.js';

const never = s => !s || s.startsWith('0001');

export class HomePage {
  constructor(app) {
    this.app = app;
    this.picked = new Set();
    this.pick = el('input', { type: 'file', multiple: true, class: 'offscreen', tabindex: -1, 'aria-hidden': 'true', onchange: () => { const f = [...this.pick.files]; this.pick.value = ''; if (f.length) this.send(f); } });
    this.gate = el('div', { class: 'gate' });
    this.lines = el('div', { class: 'gate-lines', 'aria-hidden': 'true' });
    this.drop = el('section', { class: 'drop' }, this.lines, this.gate, this.pick);
    this.shelf = el('section', { class: 'shelf' });
    this.take = el('section', { class: 'take' });
    this.box = el('div', { class: 'page home' },
      el('header', { class: 'bar' }, el('span', { class: 'brand' }, 'nakadi'), el('span', { class: 'brand-line' }, 'Who connects to whom, and on which port'), el('div', { class: 'bar-end' }, el('button', { type: 'button', class: 'btn quiet', onclick: () => namesDialog(() => {}) }, 'Names'), app.me.password && el('button', { type: 'button', class: 'btn quiet', onclick: () => app.signOut() }, 'Sign out'))),
      el('main', {}, this.drop, this.shelf, this.take));
    new ResizeObserver(debounce(() => this.weave(), 80)).observe(this.drop);
    for (const t of ['dragenter', 'dragover']) document.addEventListener(t, e => { if (this.box.isConnected && [...(e.dataTransfer?.types || [])].includes('Files')) { e.preventDefault(); this.drop.classList.add('over'); } });
    document.addEventListener('dragleave', e => { if (!e.relatedTarget) this.drop.classList.remove('over'); });
    document.addEventListener('drop', e => { if (!this.box.isConnected) return; e.preventDefault(); this.drop.classList.remove('over'); if (e.dataTransfer.files.length && !this.sending) this.send([...e.dataTransfer.files]); });
  }

  async open(s) {
    this.look = LOOKS[keep.get('look', 'threads')] ? keep.get('look', 'threads') : 'threads';
    wear(this.look);
    document.title = 'nakadi';
    this.live = true;
    if (s.with) this.picked = new Set([s.with]);
    if (!this.sending) this.rest();
    this.weave();
    this.commands();
    await this.refresh();
  }
  close() { this.live = false; clearTimeout(this.timer); }

  rest() {
    const max = this.app.me.maxUpload;
    this.gate.replaceChildren(el('h1', {}, 'Drop a tcpdump file here'), el('button', { type: 'button', class: 'btn main big', onclick: () => this.pick.click() }, 'Choose a file'),
      el('p', {}, `pcap and pcapng, also gzipped${max ? `, up to ${size(max).replace('\u00a0', ' ')}` : ''}. Drop the pieces of one long capture together.`));
  }

  // strands run into the gate and leave it sorted
  weave() {
    const W = this.drop.clientWidth, H = this.drop.clientHeight, g = this.gate.offsetWidth, c = LOOKS[this.look || 'threads'].cats, col = [c.web[0], c.db[0], c.files[0], c.infra[0], c.mail[0], c.remote[0]];
    if (!W || !H) return;
    const a = (W - g) / 2, b = (W + g) / 2, root = svg('svg', { width: W, height: H, viewBox: `0 0 ${W} ${H}`, fill: 'none', 'stroke-width': 1.6 }), beads = svg('g', { stroke: LOOKS[this.look].dark ? '#fff' : '#14233a', 'stroke-width': 4, 'stroke-linecap': 'round' });
    const inn = [3, 0, 4, 1, 5, 2], n = 6, k = [3, 5, 2, 4, 3, 5];
    inn.forEach((color, i) => {
      const y0 = H * (.08 + .84 * i / (n - 1)), m0 = H / 2 + (i - 2.5) * 24, m1 = H / 2 + (color - 2.5) * 24, y1 = H * (.08 + .84 * color / (n - 1));
      let d = '';
      for (let t = 0; t < k[i]; t++) { const o = (t - (k[i] - 1) / 2) * 2.7; d += `M0 ${r1(y0 + o)}C${r1(a * .6)} ${r1(y0 + o)} ${r1(a * .5)} ${r1(m0 + o)} ${r1(a)} ${r1(m0 + o)}M${r1(b)} ${r1(m1 + o)}C${r1(b + a * .5)} ${r1(m1 + o)} ${r1(b + a * .4)} ${r1(y1 + o)} ${W} ${r1(y1 + o)}`; }
      root.append(svg('path', { d, stroke: col[color] }));
      beads.append(svg('path', { class: 'bead', pathLength: 100, d: `M0 ${r1(y0)}C${r1(a * .6)} ${r1(y0)} ${r1(a * .5)} ${r1(m0)} ${r1(a)} ${r1(m0)}`, 'stroke-dasharray': '0 50', css: { 'animation-duration': 9 + i + 's', 'animation-delay': `-${i * 1.7}s` } }), svg('path', { class: 'bead', pathLength: 100, d: `M${r1(b)} ${r1(m1)}C${r1(b + a * .5)} ${r1(m1)} ${r1(b + a * .4)} ${r1(y1)} ${W} ${r1(y1)}`, 'stroke-dasharray': '0 50', css: { 'animation-duration': 9 + i + 's', 'animation-delay': `-${i * 2.3}s` } }));
    });
    root.append(beads);
    this.lines.replaceChildren(root);
  }

  async send(files) {
    const total = files.reduce((a, f) => a + f.size, 0), max = this.app.me.maxUpload;
    if (max && total > max) { toast(`This is ${size(total)}, and the server takes up to ${size(max)}.`, true); return; }
    const bar = el('progress', { max: 1, value: 0 }), state = el('p', { role: 'status' }, 'Sending'), t0 = performance.now();
    const u = upload(files, '', (a, b) => { bar.value = a / b; const s = (performance.now() - t0) / 1000, left = s > 1.5 && a < b ? (b - a) / (a / s) : 0; state.textContent = a >= b ? 'Checking the file' : `${size(a)} of ${size(b)}${left > 3 ? `, about ${left < 90 ? Math.ceil(left) + ' s' : Math.ceil(left / 60) + ' min'} left` : ''}`; });
    this.sending = u;
    this.gate.replaceChildren(el('h1', {}, files.length > 1 ? plural(files.length, 'file') : files[0].name), bar, state, el('button', { type: 'button', class: 'btn quiet', onclick: () => u.stop() }, 'Cancel'));
    try {
      const i = await u.done;
      this.sending = null;
      if (this.live) location.hash = '#/c/' + i.id; else this.rest();
      this.rest();
    } catch (e) {
      this.sending = null;
      this.rest();
      if (e.name !== 'AbortError') toast(e.message, true);
    }
  }

  async refresh() {
    clearTimeout(this.timer);
    let list;
    try { list = await api('captures'); } catch (e) { if (e.status !== 401) this.shelf.replaceChildren(el('p', { class: 'problem' }, e.message)); return; }
    if (!this.live) return;
    const key = JSON.stringify([list, [...this.picked]]);
    if (key !== this.key || !this.shelf.childNodes.length) { this.key = key; this.draw(list); }
    if (list.some(c => c.state === 'waiting' || c.state === 'analysing')) this.timer = setTimeout(() => this.refresh(), 600);
    else this.timer = setTimeout(() => this.refresh(), 15000);
  }

  draw(list) {
    this.take.classList.toggle('first', !list.length);
    if (!list.length) { this.shelf.replaceChildren(); return; }
    const ready = list.filter(c => c.state === 'ready'), ids = new Set(ready.map(c => c.id));
    for (const x of this.picked) if (!ids.has(x)) this.picked.delete(x);
    const two = [...this.picked], order = two.map(x => ready.find(c => c.id === x)).sort((a, b) => a.first - b.first);
    const head = el('div', { class: 'shelf-head' }, el('h2', {}, 'Captures'), ready.length > 1 && el('div', { class: 'shelf-tools' }, el('span', {}, two.length === 1 ? 'Pick one more to compare' : two.length ? '' : 'Pick two to compare them'), el('button', { type: 'button', class: 'btn', disabled: two.length !== 2, onclick: () => { location.hash = `#/compare/${order[0].id}/${order[1].id}`; } }, 'Compare')));
    const left = c => { if (c.keep || never(c.expires)) return 'kept'; const h = (new Date(c.expires) - Date.now()) / 36e5; return h < 1 ? 'deleted within the hour' : h < 48 ? `deleted in ${plural(Math.round(h), 'hour')}` : `deleted in ${plural(Math.round(h / 24), 'day')}`; };
    const row = c => {
      const ok = c.state === 'ready', box = ready.length > 1 && el('input', { type: 'checkbox', 'aria-label': `Compare ${c.name}`, disabled: !ok || !this.picked.has(c.id) && this.picked.size > 1, checked: this.picked.has(c.id), onchange: e => { if (e.target.checked) this.picked.add(c.id); else this.picked.delete(c.id); this.draw(list); } });
      const bin = el('button', { type: 'button', class: 'btn square quiet', 'aria-label': `Delete ${c.name}`, title: 'Delete', onclick: () => sure(`Delete ${c.name}?`, 'The file and its analysis are removed from the server. This cannot be undone.', 'Delete capture', async () => { await api('captures/' + c.id, { method: 'DELETE' }); this.key = ''; await this.refresh(); toast('Deleted.'); }) }, icon('close', 16));
      return el('tr', {}, ready.length > 1 && el('td', { class: 'c-box' }, box), el('td', { class: 'c-name' }, ok ? el('a', { href: '#/c/' + c.id }, c.name) : el('b', {}, c.name), el('span', {}, `${size(c.size)}${c.capturedOn ? `, on ${c.capturedOn}` : ''}`)),
        ok ? [el('td', { class: 'c-when' }, when(c.first, c.last)), el('td', { class: 'n' }, int(c.packets)), el('td', { class: 'n' }, int(c.hosts)), el('td', {}, c.findings ? el('span', { class: c.alerts ? 'bad' : '' }, plural(c.findings, 'warning')) : 'none')]
          : el('td', { colspan: 4 }, c.state === 'failed' ? el('span', { class: 'bad' }, c.error.charAt(0).toUpperCase() + c.error.slice(1) + '.') : [el('progress', c.state === 'waiting' ? {} : { max: 1, value: c.progress }), el('span', { class: 'state' }, c.state === 'waiting' ? 'Waiting' : `Reading, ${Math.round(clamp(c.progress, 0, 1) * 100)}%`)]),
        el('td', { class: 'c-left' }, left(c)), el('td', { class: 'c-bin' }, bin));
    };
    this.shelf.replaceChildren(head, el('div', { class: 'shelf-scroll' }, el('table', { class: 'captures' }, el('thead', {}, el('tr', {}, ready.length > 1 && el('th', { class: 'c-box' }, el('span', { class: 'offscreen' }, 'Compare')), el('th', { scope: 'col' }, 'File'), el('th', { scope: 'col' }, 'Taken'), el('th', { scope: 'col', class: 'n' }, 'Packets'), el('th', { scope: 'col', class: 'n' }, 'Hosts'), el('th', { scope: 'col' }, 'Warnings'), el('th', { scope: 'col' }, 'Storage'), el('th', {}, el('span', { class: 'offscreen' }, 'Delete')))), el('tbody', {}, list.map(row)))));
  }

  commands() {
    const auth = this.app.me.token ? ` -H "Authorization: Bearer ${this.app.me.token}"` : '', url = location.origin + '/api/upload/srv.pcap', port = location.port || (location.protocol === 'https:' ? 443 : 80);
    const cmd = (title, text, line) => el('div', { class: 'cmd' }, el('h3', {}, title), el('p', {}, text), el('div', { class: 'code' }, el('code', {}, line), copyButton(() => line)));
    this.take.replaceChildren(el('h2', {}, 'Take a capture'),
      cmd('On the server', 'The first 600 bytes of a packet are enough for addresses, ports and names, and keep the file small. Stop it with Ctrl+C.', 'tcpdump -i any -s 600 -w srv.pcap'),
      cmd('Send it from there', 'Without a browser. The token can only upload.', `curl -T srv.pcap${auth} ${url}`),
      cmd('Both at once', 'One minute of traffic straight into nakadi, with no file on the server.', `timeout --foreground 60 tcpdump -i any -s 600 -w - 'not (host ${location.hostname} and port ${port})' | curl -T -${auth} ${url}`));
  }
}
