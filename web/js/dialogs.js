// Windows on top of the page: export, names, warnings, about.

import { el, icon, int, plural, size, zone, when, clock, day, lasting, copy } from './util.js';
import { api, query, download, save } from './api.js';

export function dialog(title, ...body) {
  const d = el('dialog', { 'aria-label': title }, el('div', { class: 'dialog-head' }, el('h2', {}, title), el('button', { type: 'button', class: 'btn square quiet', 'aria-label': 'Close', onclick: () => d.close() }, icon('close'))), body);
  d.addEventListener('close', () => d.remove());
  d.addEventListener('pointerdown', e => { if (e.target === d) { const r = d.getBoundingClientRect(); if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) d.close(); } });
  document.body.append(d);
  d.showModal();
  return d;
}

export function toast(text, bad) {
  document.querySelector('.toast')?.remove();
  const t = el('div', { class: 'toast' + (bad ? ' is-bad' : ''), role: bad ? 'alert' : 'status' }, text);
  (document.querySelector('dialog[open]') || document.body).append(t);
  setTimeout(() => t.remove(), bad ? 8000 : 3500);
}

const FORMATS = [
  ['xlsx', 'Excel workbook', 'A sheet with everything, and one sheet per port'],
  ['csv', 'CSV table', 'One line per source, destination and port'],
  ['txt', 'Text list', 'Lines like 192.168.0.2 -> 10.20.30.40 443/tcp'],
  ['html', 'Report', 'The picture and the list in one page, ready to print'],
  ['json', 'JSON', 'For other programs'],
  ['png', 'Picture, PNG', 'What you see now, in double size'],
  ['svg', 'Picture, SVG', 'Stays sharp at any size'],
  ['pcap', 'Packets', 'Only the matching packets, for Wireshark'],
  ['iptables', 'iptables rules', 'Allows what was seen; read it before you use it'],
  ['nft', 'nftables rules', 'The same for nft -f'],
];
let last = 'xlsx';

export function exportDialog({ id, q, range, by, heading, facts, graph, order, getPicture, name }) {
  let lines = by === 'net' ? 'net' : 'ip', closed = !!order?.closed;
  const note = el('p', { class: 'dialog-note', role: 'status' });
  const go = el('button', { type: 'submit', class: 'btn main' }, 'Export');
  const opt = (value, a, b) => el('label', { class: 'choice' }, el('input', { type: 'radio', name: 'format', value, checked: value === last }), el('span', {}, el('b', {}, a), el('span', {}, b)));
  const lineOf = (v, text) => el('label', { class: 'plain-choice' }, el('input', { type: 'radio', name: 'lines', value: v, checked: lines === v, onchange: () => { lines = v; } }), text);
  const extras = el('fieldset', { class: 'extras' }, el('legend', {}, 'One line for each'), lineOf('ip', 'address'), lineOf('net', 'network'),
    graph.closed > 4 && el('label', { class: 'plain-choice' }, el('input', { type: 'checkbox', checked: closed, onchange: e => { closed = e.target.checked; } }), `Include ${plural(graph.closed, 'port')} that never answered`));
  const form = el('form', { method: 'dialog' }, el('p', { class: 'dialog-lead' }, el('b', {}, heading), el('br'), facts), el('fieldset', { class: 'choices' }, el('legend', { class: 'offscreen' }, 'Format'), FORMATS.filter(f => f[0] !== 'pcap' || graph.cap.original).map(f => opt(...f))), extras, el('div', { class: 'dialog-foot' }, note, go));
  const fit = () => { last = new FormData(form).get('format') || last; extras.disabled = ['png', 'svg', 'pcap'].includes(last); };
  form.addEventListener('change', fit);
  const d = dialog('Export', form);
  fit();
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const base = `${name.replace(/\.(gz|bz2)$/i, '').replace(/\.(pcapng|pcap|cap|dmp)$/i, '')}${q ? '_' + q.replace(/[^\w.:-]+/g, '_').replace(/:/g, '-').slice(0, 60) : ''}`;
    go.disabled = true;
    note.textContent = last === 'pcap' ? 'Collecting the packets' : 'Writing the file';
    try {
      const pic = ['png', 'svg', 'html'].includes(last) ? getPicture() : null;
      if (last === 'png') save(await (await pic).png(2), base + '.png');
      else if (last === 'svg') save(new Blob([await (await pic).svgText()], { type: 'image/svg+xml' }), base + '.svg');
      else {
        const path = `captures/${id}/export/${last}${query({ q, ...range, mode: lines, closed, sort: order?.sort, desc: order?.desc, tz: zone })}`;
        await download(path, last === 'html' ? await (await pic).png(1.6) : undefined);
      }
      d.close();
      toast('Exported.');
    } catch (err) { note.textContent = ''; toast(err.message, true); } finally { go.disabled = false; }
  });
  return d;
}

export async function namesDialog(done) {
  let text = '';
  try { text = (await api('names')).text; } catch (e) { toast(e.message, true); return; }
  const area = el('textarea', { rows: 12, spellcheck: 'false', 'aria-label': 'Names', placeholder: '10.20.30.40 web-prod\n10.20.4.0/24 Staff\n172.16.0.0/16 Branch offices', value: text });
  const go = el('button', { type: 'submit', class: 'btn main' }, 'Save names'), form = el('form', { method: 'dialog' }, el('p', { class: 'dialog-lead' }, 'One per line: an address or a network, then its name. Named networks are kept together in the pictures and lists of every capture.'), area, el('div', { class: 'dialog-foot' }, go));
  const d = dialog('Names', form);
  area.focus();
  form.addEventListener('submit', async e => {
    e.preventDefault();
    go.disabled = true;
    try { await api('names', { method: 'PUT', body: { text: area.value } }); d.close(); toast('Names saved.'); done(); } catch (err) { toast(err.message, true); } finally { go.disabled = false; }
  });
}

export function warningsDialog(list, cap, show) {
  const level = { alert: 'Look at this first', warning: 'Worth a look', notice: 'Good to know' };
  const body = ['alert', 'warning', 'notice'].map(l => { const f = list.filter(x => x.level === l); return f.length && el('section', { class: 'found ' + l }, el('h3', {}, level[l]), f.map(x => el('article', {}, el('h4', {}, x.title), el('p', {}, x.text), el('p', { class: 'found-time' }, x.first ? (x.last - x.first > 1000 ? `${clock(x.first)} to ${clock(x.last)}` : clock(x.first)) : ''), x.q && el('button', { type: 'button', class: 'btn small', onclick: () => { d.close(); show(x.q); } }, 'Show it')))); });
  const d = dialog('Warnings', list.length ? body : el('p', { class: 'dialog-lead' }, 'Nothing unusual was found in this capture.'));
  d.classList.add('drawer');
}

export function aboutDialog(info, { changed, removed }) {
  const put = (k, v) => v ? [el('dt', {}, k), el('dd', {}, v)] : null;
  const name = el('input', { type: 'text', value: info.name, maxlength: 120, 'aria-label': 'Name' });
  const other = Object.entries(info.nonIP || {}).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([k, v]) => `${k} ${int(v)}`).join(', ');
  const act = async (body, text) => { try { const x = await api('captures/' + info.id, { method: 'PATCH', body }); Object.assign(info, x); changed(x); toast(text); } catch (e) { toast(e.message, true); } };
  const keepBox = el('input', { type: 'checkbox', checked: info.keep, onchange: e => act({ keep: e.target.checked }, e.target.checked ? 'This capture is kept.' : 'This capture will be deleted in time.') });
  const d = dialog('About this capture', el('form', { method: 'dialog', class: 'rename', onsubmit: e => { e.preventDefault(); act({ name: name.value }, 'Renamed.'); } }, name, el('button', { class: 'btn', type: 'submit' }, 'Rename')),
    el('dl', { class: 'facts' }, put('Taken', when(info.first, info.last)), put('Duration', lasting(info.last - info.first)), put('Taken on', info.capturedOn), put('Packets', int(info.packets)), put('Traffic', size(info.bytes)), put('Connections', int(info.conns)), put('Hosts', int(info.hosts)), put('File', info.files.length > 1 ? `${plural(info.files.length, 'file')}, ${size(info.size)}` : size(info.size)), put('Not listed', other && other + ' packets')),
    (info.notes || []).map(n => el('p', { class: 'note' }, n)),
    el('div', { class: 'dialog-foot' }, el('label', { class: 'plain-choice' }, keepBox, info.expires && !info.expires.startsWith('0001') ? `Keep it, otherwise it is deleted on ${day(info.expires)}` : 'Keep it'), el('button', { type: 'button', class: 'btn danger', onclick: () => sure(`Delete ${info.name}?`, 'The file and its analysis are removed from the server. This cannot be undone.', 'Delete capture', async () => { await api('captures/' + info.id, { method: 'DELETE' }); d.close(); removed(); }) }, 'Delete')));
}

export function sure(title, text, word, act) {
  const go = el('button', { type: 'button', class: 'btn danger' }, word);
  const d = dialog(title, el('p', { class: 'dialog-lead' }, text), el('div', { class: 'dialog-foot' }, el('button', { type: 'button', class: 'btn quiet', onclick: () => d.close() }, 'Cancel'), go));
  d.classList.add('narrow');
  go.addEventListener('click', async () => { go.disabled = true; try { await act(); d.close(); } catch (e) { toast(e.message, true); go.disabled = false; } });
}

export const copyButton = text => { const b = el('button', { type: 'button', class: 'btn small', onclick: async () => { const ok = await copy(text()); b.textContent = ok ? 'Copied' : 'Select it by hand'; setTimeout(() => { b.textContent = 'Copy'; }, 1800); } }, 'Copy'); return b; };
