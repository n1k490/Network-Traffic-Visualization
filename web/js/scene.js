// What the three pictures have in common: words on marks, line weight,
// tooltips, and the order that keeps lines from crossing.

import { int, plural, size, lasting, el } from './util.js';

const kinds = { internet: 'Internet', private: 'Other networks', multicast: 'Multicast', rest: 'Others' };
export const title = n => kinds[n.kind] || (n.own && n.name) || n.addr;
export const second = n => {
  const many = n.hosts > 1 || n.kind !== 'host';
  const count = n.hosts ? (n.part ? plural(n.hosts, 'other host') : plural(n.hosts, 'host')) : '';
  if (kinds[n.kind]) return n.kind === 'multicast' ? plural(n.hosts, 'group') : n.hosts ? plural(n.hosts, n.part ? 'other address' : 'address', n.part ? 'other addresses' : 'addresses') : '';
  if (many) return n.own ? [n.addr, count].filter(Boolean).join(', ') : count || 'network';
  return n.own ? n.addr : n.name || '';
};
// the small line below an address
export const under = n => n.here && !second(n) ? 'captured here' : second(n);
export const isNet = n => n.kind !== 'host';
export const portName = p => p.kind === 'closed' ? plural(p.count, 'closed port') : p.kind === 'more' ? plural(p.count, 'more port') : p.kind === 'proto' ? p.proto : `${p.port}/${p.proto}`;
export const portLabel = p => p.kind === 'closed' || p.kind === 'more' || p.app === '' || p.app === undefined ? portName(p) : p.kind === 'proto' ? p.app : `${portName(p)} ${p.app}`;
// A mark can stand for several ports. This is the part of it that one
// destination has, and the port itself when it is a single one.
export function here(sc, d, i) {
  const p = sc.ports[i], f = sc.dst[d]?.fold?.[i];
  if (!f) return p;
  if (!f.q) return { ...p, count: f.n };
  const [a, b] = f.q.split('/');
  return { ...p, count: 1, q: f.q, only: f.q, ...(b ? { kind: 'port', port: Number(a), proto: b } : { kind: 'proto', proto: a, app: a }) };
}
export const verdict = st => st === 'refused' ? 'refused' : st === 'open' ? '' : 'no reply';

// weight of a line: one step per power of ten
export const steps = b => Math.max(1, Math.min(6, Math.floor(Math.log10(Math.max(b, 1))) - 3));

export function build(g) {
  const links = g.links.map((l, i) => ({ ...l, i, bytes: l.up + l.dn, k: steps(l.up + l.dn), ok: l.st === 'open' }));
  return { g, src: g.src, ports: g.ports, dst: g.dst, links, focus: g.focus, inward: !!g.focus && g.focus.dir === 'in' && g.dst.length === 1, outward: !!g.focus && g.focus.dir === 'out' && g.src.length === 1 };
}

// ---- tooltips

const line = (k, v) => v ? el('div', { class: 'tip-row' }, el('span', {}, k), el('b', {}, v)) : null;
const both = n => { const a = title(n), b = second(n); return b ? `${a}, ${b}` : a; };

export function linkTip(sc, l) {
  const p = sc.ports[l.p], v = verdict(l.st);
  return [el('strong', {}, `${title(sc.src[l.s])} to ${title(sc.dst[l.d])}`), el('div', {}, portLabel(p)), v && el('div', { class: 'tip-bad' }, v),
    line('Connections', int(l.conns)), line('From source', size(l.up)), line('From destination', size(l.dn))];
}
export function markTip(sc, side, i) {
  if (side === 'port') {
    const p = sc.ports[i];
    return [el('strong', {}, portLabel(p)), p.ver && el('div', {}, p.ver), p.kind === 'closed' && el('div', {}, 'Nobody got an answer on these ports.'),
      line('Sources', int(p.srcs)), line('Connections', int(p.conns)), line('Traffic', size(p.bytes))];
  }
  const n = sc[side][i];
  return [el('strong', {}, both(n)), n.here && el('div', {}, 'The capture was taken here.'),
    line(side === 'src' ? 'Connections opened' : 'Connections accepted', int(n.conns)), line('Traffic', size(n.bytes)), isNet(n) && n.hosts > 1 && el('div', { class: 'tip-more' }, 'Every IP shows them one by one.')];
}
export { lasting };

// ---- order without crossings

// links: [{a, b, w}] between two columns; orders are arrays of positions
function crossings(links, pa, pb) {
  let c = 0;
  for (let i = 0; i < links.length; i++) for (let j = i + 1; j < links.length; j++) {
    const x = links[i], y = links[j];
    if ((pa[x.a] - pa[y.a]) * (pb[x.b] - pb[y.b]) < 0) c += Math.min(x.w, y.w);
  }
  return c;
}
const positions = order => { const p = []; order.forEach((x, i) => { p[x] = i; }); return p; };

// Three columns. Fixed columns keep the order they come in.
export function untangle(sc, { portsFixed = false, ms = 250 } = {}) {
  const ns = sc.src.length, np = sc.ports.length, nd = sc.dst.length;
  const left = new Map(), right = new Map();
  for (const l of sc.links) {
    const a = l.s * 1000 + l.p, b = l.p * 1000 + l.d;
    left.set(a, (left.get(a) || 0) + l.k); right.set(b, (right.get(b) || 0) + l.k);
  }
  const L = [...left].map(([k, w]) => ({ a: Math.floor(k / 1000), b: k % 1000, w })), R = [...right].map(([k, w]) => ({ a: Math.floor(k / 1000), b: k % 1000, w }));
  const cost = o => { const s = positions(o.s), p = positions(o.p), d = positions(o.d); let far = 0; const n = (v, m) => m > 1 ? v / (m - 1) : .5;
    for (const l of sc.links) far += Math.abs(n(s[l.s], ns) - n(p[l.p], np)) + Math.abs(n(p[l.p], np) - n(d[l.d], nd));
    // strands of one gate keep their height through it, so they can also cross behind it
    let through = 0; for (let i = 0; i < sc.links.length; i++) for (let j = i + 1; j < sc.links.length; j++) { const x = sc.links[i], y = sc.links[j]; if (x.p === y.p && (s[x.s] - s[y.s]) * (d[x.d] - d[y.d]) < 0) through += 1; }
    return crossings(L, s, p) + crossings(R, p, d) + through + far * .4; };
  const range = n => Array.from({ length: n }, (_, i) => i);
  let best = null;
  const t0 = performance.now();
  const starts = [range(np), range(np).sort((a, b) => sc.ports[a].cat < sc.ports[b].cat ? -1 : 1), range(np).reverse()];
  for (const p0 of portsFixed ? [range(np)] : starts) {
    let o = { s: range(ns), p: p0, d: range(nd) };
    const by = (n, pull) => range(n).map(i => ({ i, v: pull(i) })).sort((a, b) => a.v - b.v || a.i - b.i).map(x => x.i);
    for (let it = 0; it < 14; it++) {
      const p = positions(o.p), at = (list, side, i, other, pos) => { let s = 0, w = 0; for (const l of list) if (l[side] === i) { s += pos[l[other]] * l.w; w += l.w; } return w ? s / w : 0; };
      o = { ...o, s: by(ns, i => at(L, 'a', i, 'b', p)), d: by(nd, i => at(R, 'b', i, 'a', p)) };
      if (!portsFixed) {
        const s = positions(o.s), d = positions(o.d);
        o = { ...o, p: by(np, i => at(L, 'b', i, 'a', s) / Math.max(1, ns - 1) + at(R, 'a', i, 'b', d) / Math.max(1, nd - 1)) };
      }
      const c = cost(o);
      if (!best || c < best.c) best = { o, c };
    }
  }
  // swap neighbours while it helps
  for (let better = true; better && performance.now() - t0 < ms;) {
    better = false;
    for (const key of portsFixed ? ['s', 'd'] : ['s', 'p', 'd']) for (let gap = 1; gap <= 3; gap++) for (let i = 0; i + gap < best.o[key].length; i++) {
      if (performance.now() - t0 > ms) break;
      const a = best.o[key].slice(); [a[i], a[i + gap]] = [a[i + gap], a[i]];
      const o = { ...best.o, [key]: a }, c = cost(o);
      if (c < best.c - 1e-9) { best = { o, c }; better = true; }
    }
  }
  return best ? best.o : { s: range(ns), p: range(np), d: range(nd) };
}
