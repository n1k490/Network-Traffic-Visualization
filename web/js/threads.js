// Threads: sources on the left, ports as gates in the middle, destinations on
// the right. A connection is a strand of one to six threads, pulled straight
// through its gate. For a single host the gates are docked at the host.

import { svg, r1, cut, clamp, plural, size, measure } from './util.js';
import { LOOKS, inkOn } from './looks.js';
import { title, second, under, isNet, portName, untangle } from './scene.js';

const T = LOOKS.threads, F = T.font, LGAP = 2.4, HEAD = 74, FOOT = 40;
const stitch = { 'font-family': `Handjet, ${F}`, 'font-weight': 700, css: { 'font-variation-settings': '"ELGR" 1, "ELSH" 13' } };

export const bend = (x0, y0, x1, y1) => `C${r1((x0 + x1) / 2)} ${r1(y0)} ${r1((x0 + x1) / 2)} ${r1(y1)} ${r1(x1)} ${r1(y1)}`;
export function part(x0, y0, x1, y1, u) { // the first piece of the same curve, and what is left
  const m = (a, b) => [a[0] + (b[0] - a[0]) * u, a[1] + (b[1] - a[1]) * u], c = (x0 + x1) / 2;
  const p = [[x0, y0], [c, y0], [c, y1], [x1, y1]], a = m(p[0], p[1]), b = m(p[1], p[2]), d = m(p[2], p[3]), e = m(a, b), g = m(b, d), h = m(e, g), t = q => q.map(r1).join(' ');
  return { d: `C${t(a)} ${t(e)} ${t(h)}`, end: h, rest: `M${t(h)}C${t(g)} ${t(d)} ${t(p[3])}` };
}

// how many marks fit
export function room(W, H, focus) {
  const h = H - HEAD - FOOT;
  if (focus === 'in') return { src: clamp(Math.floor((h + 10) / 52), 4, 40), ports: clamp(Math.floor((h - 40) / 46), 4, 24), dst: 3 };
  if (focus === 'out') return { src: 3, ports: clamp(Math.floor((h + 8) / 38), 4, 30), dst: clamp(Math.floor((h + 10) / 52), 4, 40) };
  return { src: clamp(Math.floor((h + 10) / 52), 4, 40), ports: clamp(Math.floor((h + 8) / 38), 4, 30), dst: clamp(Math.floor((h + 10) / 52), 4, 40) };
}

function column(order, heights, top, height, most) {
  const sum = order.reduce((a, i) => a + heights[i], 0), free = height - sum, gap = order.length > 1 ? clamp(free / (order.length - 1), 0, most) : 0;
  let y = top + Math.max(0, (height - sum - gap * (order.length - 1)) / 2);
  const at = [];
  for (const i of order) { at[i] = { y, h: heights[i] }; y += heights[i] + gap; }
  return at;
}

export function draw(sc, W, H, paint) {
  const { inward, outward } = sc, M = 28, h = H - HEAD - FOOT;
  const tagW = clamp(W * .16, 172, 216), plateW = clamp(W * .24, 216, 300);
  const minGate = inward ? 42 : 29, order = untangle(sc, { portsFixed: inward });

  // threads get thinner when they would not fit
  const of = { src: sc.src.map(() => []), port: sc.ports.map(() => []), dst: sc.dst.map(() => []) };
  for (const l of sc.links) { of.src[l.s].push(l); of.port[l.p].push(l); of.dst[l.d].push(l); }
  let pitch = 2.7, most = 6, minHost = 42;
  const wide = l => Math.min(l.k, most) * pitch, inner = ls => ls.reduce((a, l) => a + wide(l), 0) + Math.max(0, ls.length - 1) * LGAP * pitch / 2.7;
  const total = (hs, gap) => hs.reduce((a, b) => a + b + gap, -gap), columns = () => [[of.src, minHost, 9], [of.port, minGate, 7], [of.dst, minHost, 9]];
  const fits = () => columns().every(([ls, least, gap]) => total(ls.map(x => Math.max(least, inner(x))), gap) <= h);
  while (!fits() && (pitch > .9 || most > 2)) { if (pitch > 1.5 || most <= 3 && pitch > 1.1 || most <= 2) pitch *= .94; else { most--; pitch = 2.2; } }
  if (!fits()) minHost = 34;
  // what is still too much is drawn tighter where it leaves and arrives
  const heights = (lists, least) => {
    const gap = Math.min(5, least / 6), at = q => lists.map(ls => Math.max(least, q * inner(ls)));
    let lo = 0, hi = 1;
    if (total(at(1), gap) <= h) return at(1);
    for (let i = 0; i < 24; i++) { const q = (lo + hi) / 2; if (total(at(q), gap) > h) hi = q; else lo = q; }
    return at(lo);
  };
  const pos = {
    src: column(order.s, heights(of.src, outward ? h * .5 : minHost), HEAD, h, 46), port: column(order.p, heights(of.port, minGate), HEAD + (inward ? 14 : 0), h - (inward ? 28 : 0), inward ? 34 : 40),
    dst: column(order.d, heights(of.dst, inward ? h * .5 : minHost), HEAD, h, 46),
  };
  if (inward || outward) { // the host is a plate as tall as its gates
    const side = inward ? 'dst' : 'src', a = Math.min(...pos.port.map(p => p.y)), b = Math.max(...pos.port.map(p => p.y + p.h)), mid = (a + b) / 2, hh = clamp(inward ? b - a + 28 : (b - a) * .6, 210, h);
    pos[side][0] = { y: clamp(mid - hh / 2, HEAD, HEAD + h - hh), h: hh };
  }
  // a gate is as wide as its longest name needs, within reason
  const tall = pos.port.every(b => b.h >= 40), fs = tall ? 40 : 29, numW = p => p.kind === 'port' ? measure(String(p.port), `700 ${fs}px Handjet`) + 4 + measure('/' + p.proto, `500 13px ${F}`) + 1 : p.kind === 'proto' && !p.app ? measure(p.proto, `700 ${fs}px Handjet`) : 0;
  const gateW = clamp(Math.max(...sc.ports.map(p => numW(p) + 34 + Math.max(measure(p.app || '', `${inward ? 700 : 600} 14px ${F}`), inward && numW(p) ? measure(plural(p.srcs, 'source'), `400 13px ${F}`) : 0))), inward ? clamp(W * .18, 180, 220) : clamp(W * .13, 156, 192), inward ? W * .24 : W * .2);
  const S0 = M, X0 = M + (outward ? plateW : tagW), D1 = W - M, D0 = D1 - (inward ? plateW : tagW);
  const G1 = inward ? D0 : (X0 + D0) / 2 + gateW / 2, G0 = G1 - gateW, X1 = D0 - 11;
  const rank = { s: [], p: [], d: [] };
  for (const k of ['s', 'p', 'd']) order[k].forEach((x, i) => { rank[k][x] = i; });
  const at = sc.links.map(() => ({}));
  const spread = (lists, boxes, key, cmp) => lists.forEach((ls, i) => {
    const f = Math.min(1, (boxes[i].h - 2) / Math.max(1, inner(ls)));
    let y = boxes[i].y + (boxes[i].h - inner(ls) * f) / 2;
    for (const l of [...ls].sort(cmp)) { at[l.i][key] = y + wide(l) * f / 2; at[l.i][key + 'f'] = f; y += (wide(l) + LGAP * pitch / 2.7) * f; }
  });
  spread(of.src, pos.src, 's', (a, b) => rank.p[a.p] - rank.p[b.p] || rank.d[a.d] - rank.d[b.d]);
  spread(of.port, pos.port, 'p', (a, b) => rank.s[a.s] - rank.s[b.s] || rank.d[a.d] - rank.d[b.d]);
  spread(of.dst, pos.dst, 'd', (a, b) => rank.p[a.p] - rank.p[b.p] || rank.s[a.s] - rank.s[b.s]);

  const defs = svg('defs'), strands = svg('g', { fill: 'none', 'stroke-width': r1(Math.max(.9, pitch * .6)) }), beads = svg('g', { class: 'beads', fill: 'none', stroke: '#ffffff', 'stroke-width': 4.4, 'stroke-linecap': 'round', 'pointer-events': 'none' }), tags = svg('g'), gates = svg('g');
  const fades = {};
  const fade = col => fades[col] ||= (() => {
    const id = 'f' + col.slice(1);
    defs.append(svg('linearGradient', { id, gradientUnits: 'userSpaceOnUse', x1: X0, y1: 0, x2: G0, y2: 0 }, svg('stop', { offset: 0, 'stop-color': col, 'stop-opacity': .5 }), svg('stop', { offset: 1, 'stop-color': col })));
    return `url(#${id})`;
  })();

  const links = [], shown = [...sc.links].sort((a, b) => Number(b.ok) - Number(a.ok) || b.k - a.k);
  let n = 0;
  for (const l of shown) {
    const p = at[l.i], col = paint.color('threads', sc.ports[l.p]), k = Math.min(l.k, most);
    let d = '', rest = '', end = null, full = '';
    for (let i = 0; i < k; i++) {
      const o = (i - (k - 1) / 2) * pitch, ys = p.s + o * p.sf, yp = p.p + o * p.pf, yd = p.d + o * p.df;
      if (inward) {
        if (l.ok) d += `M${r1(X0)} ${r1(ys)}${bend(X0, ys, G0 - 9, yp)}`;
        else { const c = part(X0, ys, G0 - 9, yp, .8); d += `M${r1(X0)} ${r1(ys)}${c.d}`; rest += c.rest; end = c.end; }
      } else {
        d += `M${r1(X0)} ${r1(ys)}${bend(X0, ys, G0, yp)}L${r1(G1)} ${r1(yp)}`;
        if (l.ok) d += bend(G1, yp, X1, yd); else { const c = part(G1, yp, X1, yd, .34); d += c.d; rest += c.rest; end = c.end; }
      }
    }
    if (inward) full = `M${r1(X0)} ${r1(p.s)}${l.ok ? bend(X0, p.s, G0 - 9, p.p) : part(X0, p.s, G0 - 9, p.p, .8).d}`;
    else full = `M${r1(X0)} ${r1(p.s)}${bend(X0, p.s, G0, p.p)}L${r1(G1)} ${r1(p.p)}${l.ok ? bend(G1, p.p, X1, p.d) : part(G1, p.p, X1, p.d, .34).d}`;
    const half = k * pitch / 2 * (inward ? p.pf : p.df) + 2.6 * Math.max(.6, inward ? p.pf : p.df), tipX = inward ? G0 - 1 : D0 - 1, tipY = inward ? p.p : p.d, g = svg('g', { class: 'link' },
      svg('path', { d: full, stroke: '#000', 'stroke-opacity': 0, 'stroke-width': Math.max(12, k * pitch + 6), 'pointer-events': 'stroke' }),
      svg('path', { d, stroke: fade(col) }),
      l.ok ? svg('path', { d: `M${r1(tipX - 10)} ${r1(tipY - half)}L${r1(tipX)} ${r1(tipY)}L${r1(tipX - 10)} ${r1(tipY + half)}Z`, fill: col, stroke: 'none' })
        : [svg('path', { d: rest, stroke: col, 'stroke-dasharray': '1 7', opacity: .6 }), svg('path', { d: `M${r1(end[0] - 4.5)} ${r1(end[1] - 4.5)}l9 9m0 -9l-9 9`, stroke: T.ink, 'stroke-width': 2.2 })]);
    strands.append(g);
    let bead = null;
    if (n++ < 70) {
      const run = 9 + (l.i * 7) % 6;
      bead = svg('path', { class: 'bead', d: full, pathLength: 100, 'stroke-dasharray': `0 ${r1(100 / Math.ceil(k / 2))}`, css: { 'animation-duration': run + 's', 'animation-delay': `-${(l.i * 37) % 100 / 10}s` } });
      beads.append(bead);
    }
    links[l.i] = { g, bead };
  }

  const marks = [];
  const mark = (side, i, label, ...kids) => { const g = svg('g', { class: 'mark', tabindex: 0, role: 'button', 'aria-label': label }, kids); marks.push({ side, i, g }); return g; };
  const stack = (x, y, w, hh, solid) => [6, 3].map((o, i) => svg('rect', { x: r1(x + o * 1.6), y: r1(y + o), width: r1(w - o * 3.2), height: r1(hh), rx: 4, fill: solid ? T.ink : T.ground, 'fill-opacity': solid ? [.3, .6][i] : 1, stroke: solid ? 'none' : T.tag, 'stroke-width': 1.3, 'stroke-opacity': [.5, .8][i] }));
  const label = (x, mid, w, n, solid) => {
    const a = title(n), b = under(n), c1 = solid ? T.deep : T.ink, c2 = solid ? T.deep2 : T.ink2;
    return [svg('text', { x: r1(x), y: r1(mid + (b ? -3 : 5)), 'font-size': 15, 'font-weight': solid ? 700 : 600, fill: c1 }, cut(a, `${solid ? 700 : 600} 15px ${F}`, w)),
      b && svg('text', { x: r1(x), y: r1(mid + 13.5), 'font-size': 13, fill: c2 }, cut(b, `400 13px ${F}`, w))];
  };
  const big = (x, y, w, hh, solid) => { // the host everything is about
    const f = sc.focus, c1 = solid ? T.deep : T.ink, c2 = solid ? T.deep2 : T.ink2, head = f.own ? f.name : f.addr, sub = f.own ? f.addr : f.name, t = sc.g.totals;
    let fs = 30; while (fs > 15 && measure(head, `700 ${fs}px ${F}`) > w - 44) fs--;
    const lines = [sub, f.here ? 'captured here' : ''].filter(Boolean), facts = [plural(inward ? t.srcs : t.dsts, inward ? 'source' : 'destination'), plural(t.conns, 'connection'), size(t.up + t.dn)];
    let yy = y + hh / 2 - (fs + lines.length * 21 + 14 + facts.length * 21) / 2 + fs * .8;
    const out = [svg('text', { x: r1(x + 22), y: r1(yy), 'font-size': fs, 'font-weight': 700, fill: c1 }, cut(head, `700 ${fs}px ${F}`, w - 40))];
    for (const s of lines) { yy += 21; out.push(svg('text', { x: r1(x + 22), y: r1(yy + 2), 'font-size': 14, fill: c2 }, cut(s, `400 14px ${F}`, w - 40))); }
    yy += 16;
    for (const s of facts) { yy += 21; out.push(svg('text', { x: r1(x + 22), y: r1(yy), 'font-size': 14, 'font-weight': 600, fill: c1 }, s)); }
    return out;
  };

  sc.src.forEach((x, i) => {
    const b = pos.src[i], w = X0 - S0;
    tags.append(mark('src', i, `Source ${title(x)} ${second(x)}`, isNet(x) && !outward && stack(S0, b.y, w, b.h, false),
      svg('rect', { x: S0 + .75, y: r1(b.y + .75), width: r1(w - 1.5), height: r1(b.h - 1.5), rx: 4, fill: T.ground, stroke: outward ? T.ink : T.tag, 'stroke-width': outward ? 2.5 : 1.5 }),
      outward ? big(S0, b.y, w, b.h, false) : label(S0 + 13, b.y + b.h / 2, w - 24, x, false)));
  });
  sc.dst.forEach((x, i) => {
    const b = pos.dst[i], w = D1 - D0;
    tags.append(mark('dst', i, `Destination ${title(x)} ${second(x)}`, isNet(x) && !inward && stack(D0, b.y, w, b.h, true),
      svg('rect', { x: r1(D0), y: r1(b.y), width: r1(w), height: r1(b.h), rx: 4, fill: T.ink }),
      inward ? big(D0, b.y, w, b.h, true) : label(D0 + 13, b.y + b.h / 2, w - 24, x, true)));
  });
  sc.ports.forEach((p, i) => {
    const b = pos.port[i], c = paint.color('threads', p), ink = inkOn(c, T.deep), mid = b.y + b.h / 2, dead = p.st !== 'open', fg = dead ? T.ink : ink;
    const kids = [svg('rect', { x: r1(G0), y: r1(b.y), width: r1(gateW), height: r1(b.h), rx: 4, fill: T.ground }), svg('rect', dead ? { x: r1(G0 + .75), y: r1(b.y + .75), width: r1(gateW - 1.5), height: r1(b.h - 1.5), rx: 4, fill: T.ground, stroke: c, 'stroke-width': 1.5, 'stroke-dasharray': '5 4' } : { x: r1(G0), y: r1(b.y), width: r1(gateW), height: r1(b.h), rx: 4, fill: c })];
    const from = plural(p.srcs, 'source');
    if (p.kind === 'port' || p.kind === 'proto' && !p.app) {
      const num = p.kind === 'port' ? String(p.port) : p.proto, w0 = measure(num, `700 ${fs}px Handjet`), nx = G0 + 12;
      kids.push(svg('text', { ...stitch, x: r1(nx), y: r1(mid + fs * .31), 'font-size': fs, fill: fg }, num));
      const w1 = p.kind === 'port' ? measure('/' + p.proto, `500 13px ${F}`) + 5 : 0;
      if (w1) kids.push(svg('text', { x: r1(nx + w0 + 4), y: r1(mid + fs * .31), 'font-size': 13, 'font-weight': 500, fill: fg }, '/' + p.proto));
      const left = gateW - 24 - w0 - w1 - 8, app = dead ? (p.st === 'refused' ? 'refused' : 'no reply') : p.app || '';
      if (inward && b.h >= 38) {
        kids.push(app && svg('text', { x: r1(G1 - 12), y: r1(mid - 2.5), 'text-anchor': 'end', 'font-size': 14, 'font-weight': 700, fill: fg }, cut(app, `700 14px ${F}`, left)),
          svg('text', { x: r1(G1 - 12), y: r1(mid + (app ? 14 : 5)), 'text-anchor': 'end', 'font-size': 13, fill: fg }, cut(from, `400 13px ${F}`, left)));
      } else if (app) kids.push(svg('text', { x: r1(G1 - 12), y: r1(mid + 5), 'text-anchor': 'end', 'font-size': 14, 'font-weight': 600, fill: fg }, cut(app, `600 14px ${F}`, left)));
    } else {
      const name = p.kind === 'proto' ? p.app : portName(p);
      kids.push(svg('text', { x: r1(G0 + 13), y: r1(mid + (inward ? -2.5 : 5)), 'font-size': 15, 'font-weight': 700, fill: fg }, cut(name, `700 15px ${F}`, gateW - 24)),
        inward && svg('text', { x: r1(G0 + 13), y: r1(mid + 14), 'font-size': 13, fill: fg }, from));
    }
    gates.append(mark('port', i, `Port ${portName(p)} ${p.app || ''}`, kids));
  });

  // words above the columns
  const cap = (x, anchor, a, b) => [svg('text', { x: r1(x), y: 32, 'text-anchor': anchor, 'font-size': 23, 'font-weight': 700, fill: T.ink }, a), svg('text', { x: r1(x), y: 52, 'text-anchor': anchor, 'font-size': 14, fill: T.ink2 }, b)];
  const heads = svg('g', { 'pointer-events': 'none' },
    svg('rect', { x: S0 + 1.25, y: 19, width: 20, height: 20, rx: 4, fill: 'none', stroke: T.tag, 'stroke-width': 2.5 }), svg('path', { d: `M${S0 + 21} 29H${S0 + 34}`, stroke: T.ink, 'stroke-width': 2.5 }),
    cap(S0 + 46, 'start', 'Source', 'opens the connection'),
    cap((G0 + G1) / 2, 'middle', 'Port', inward ? 'that answers' : 'and protocol'),
    svg('path', { d: `M${r1(D0)} 29h8`, stroke: T.ink, 'stroke-width': 2.5 }), svg('path', { d: `M${r1(D0 + 6)} 23l7 6l-7 6Z`, fill: T.ink }), svg('rect', { x: r1(D0 + 14), y: 19, width: 20, height: 20, rx: 4, fill: T.ink }),
    cap(D0 + 46, 'start', 'Destination', 'accepts it'));

  // how to read the strands
  const legend = svg('g', { transform: `translate(${M} ${H - 18})`, 'pointer-events': 'none' });
  let x = 0;
  const sample = (k, text, broken) => {
    const w = 42; let d = '';
    for (let i = 0; i < k; i++) d += `M${x} ${r1((i - (k - 1) / 2) * 2.7)}h${broken ? 20 : w}`;
    legend.append(svg('path', { d, stroke: T.cats.web[0], 'stroke-width': 1.6 }));
    if (broken) legend.append(svg('path', { d: `M${x + 17} -5l9 9m0 -9l-9 9`, stroke: T.ink, 'stroke-width': 2.2 }), svg('path', { d: `M${x + 31} -.5h14`, stroke: T.cats.web[0], 'stroke-width': 1.6, 'stroke-dasharray': '1 5' }));
    legend.append(svg('text', { x: x + w + 9, y: 5, 'font-size': 13.5, fill: T.ink2 }, text));
    x += w + 9 + measure(text, `400 13.5px ${F}`) + 26;
  };
  const seen = sc.links.reduce((a, l) => Math.max(a, l.k), 1), upTo = ['', 'under 100 KB', 'under 1 MB', 'under 10 MB', 'under 100 MB', 'under 1 GB', '1 GB and more'], over = ['', '', 'over 100 KB', 'over 1 MB', 'over 10 MB', 'over 100 MB'];
  const last = Math.min(seen, most); // the thickest strand stands for everything above it when there is no room for more
  for (const k of [...new Set([1, last > 4 ? 3 : last > 2 ? 2 : 1, last])]) sample(k, k === last && seen > most ? over[k] : upTo[k]);
  if (sc.links.some(l => !l.ok)) sample(1, 'refused or no reply', true);

  const root = svg('svg', { xmlns: 'http://www.w3.org/2000/svg', width: W, height: H, viewBox: `0 0 ${W} ${H}`, 'font-family': F, role: 'group', 'aria-label': 'Who connects to whom, and on which port' }, defs, heads, strands, beads, tags, gates, legend);
  return { root, links, marks, hero: inward ? { side: 'dst', i: 0 } : outward ? { side: 'src', i: 0 } : null };
}
