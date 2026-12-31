// Orbit: every host sits once on a ring. A hollow piece of the ring opens
// connections, a solid piece is an open port. Comets fly from the source and
// their head touches the port. For a single host the host is the centre.

import { el, svg, r1, cut, clamp, measure, plural, int, size } from './util.js';
import { LOOKS, inkOn } from './looks.js';
import { title, under, isNet, here, portLabel, markTip } from './scene.js';

const T = LOOKS.orbit, F = T.font, TAU = 2 * Math.PI, BAND = 50, SEG = 2.5, LAB = 41;

export function room(W, H, focus) {
  const sides = clamp(Math.floor((H - 96) / LAB) * 2, 8, 30);
  if (focus === 'in') return { src: sides, ports: 12, dst: 3 };
  if (focus === 'out') return { src: 3, ports: 16, dst: clamp(sides - 2, 8, 24) };
  return { src: clamp(sides - 4, 8, 24), ports: 16, dst: 24, once: 1 };
}

const near = a => { a %= TAU; return a < 0 ? a + TAU : a; };
const gapOf = (a, b) => { const d = near(a - b); return d > Math.PI ? TAU - d : d; };

function geometry(CX, CY) {
  const pt = (a, r) => [CX + r * Math.cos(a), CY + r * Math.sin(a)];
  const sector = (a0, a1, r0, r1_, c = 4) => {
    c = Math.min(c, (a1 - a0) * r0 / 3, (r1_ - r0) / 3);
    const d0 = c / r0, d1 = c / r1_, big = a1 - a0 - 2 * d1 > Math.PI ? 1 : 0, P = (a, r) => pt(a, r).map(r1).join(' ');
    return `M${P(a0, r0 + c)}L${P(a0, r1_ - c)}Q${P(a0, r1_)} ${P(a0 + d1, r1_)}A${r1_} ${r1_} 0 ${big} 1 ${P(a1 - d1, r1_)}Q${P(a1, r1_)} ${P(a1, r1_ - c)}L${P(a1, r0 + c)}Q${P(a1, r0)} ${P(a1 - d0, r0)}A${r0} ${r0} 0 ${big} 0 ${P(a0 + d0, r0)}Q${P(a0, r0)} ${P(a0, r0 + c)}Z`;
  };
  const arc = (a0, a1, r) => `M${pt(a0, r).map(r1).join(' ')}A${r1(r)} ${r1(r)} 0 ${a1 - a0 > Math.PI ? 1 : 0} 1 ${pt(a1, r).map(r1).join(' ')}`;
  return { pt, sector, arc };
}
const bezier = p => u => { const v = 1 - u; return [0, 1].map(i => v * v * v * p[0][i] + 3 * v * v * u * p[1][i] + 3 * v * u * u * p[2][i] + u * u * u * p[3][i]); };
// leaves and arrives straight, and goes around the middle instead of through it
const swirl = (G, a, b, r0, r1_) => { let d = near(b - a); if (d > Math.PI) d -= TAU; return u => G.pt(a + d * (u - Math.sin(TAU * u) / TAU), r0 + (r1_ - r0) * u ** (1 + Math.abs(d) * .12)); };

// a comet along a curve: thin and faint at the source, wide and bright at the port
function comet(l, curve, width, col, defs, links, beads, stop = .7) {
  const end = l.ok ? 1 : stop, w1 = Math.max(1.4, width / 2), A = [], B = [], N = 30, mid = [];
  for (let i = 0; i <= N; i++) {
    const u = i / N * end, q = curve(u), f = curve(Math.min(1, u + .004)), g0 = curve(Math.max(0, u - .004)), t = [f[0] - g0[0], f[1] - g0[1]], m = Math.hypot(...t) || 1, w = .45 + (w1 - .45) * (i / N) ** 1.5;
    A.push([q[0] - t[1] / m * w, q[1] + t[0] / m * w]); B.push([q[0] + t[1] / m * w, q[1] - t[0] / m * w]); mid.push(q);
  }
  const e = mid[N], s = mid[0], id = 'c' + l.i, path = 'M' + mid.map(q => q.map(r1).join(' ')).join('L');
  defs.append(svg('linearGradient', { id, gradientUnits: 'userSpaceOnUse', x1: r1(s[0]), y1: r1(s[1]), x2: r1(e[0]), y2: r1(e[1]) },
    svg('stop', { offset: 0, 'stop-color': col, 'stop-opacity': .16 }), svg('stop', { offset: .55, 'stop-color': col, 'stop-opacity': .5 }), svg('stop', { offset: 1, 'stop-color': col })));
  const g = svg('g', { class: 'link' }, svg('path', { d: path, fill: 'none', stroke: '#000', 'stroke-opacity': 0, 'stroke-width': Math.max(11, width + 6), 'pointer-events': 'stroke' }),
    svg('path', { d: 'M' + [...A, ...B.reverse()].map(q => q.map(r1).join(' ')).join('L') + 'Z', fill: `url(#${id})` }),
    l.ok ? svg('circle', { cx: r1(e[0]), cy: r1(e[1]), r: r1(Math.max(2.6, w1 * .9)), fill: T.ink }) : svg('path', { d: `M${r1(e[0] - 4.5)} ${r1(e[1] - 4.5)}l9 9m0 -9l-9 9`, stroke: T.ink, 'stroke-width': 2.2, fill: 'none' }));
  let bead = null;
  if (l.ok && beads.childNodes.length < 60) {
    bead = svg('path', { class: 'bead', d: path, pathLength: 100, 'stroke-dasharray': `0 ${r1(100 / Math.ceil(l.k / 2))}`, css: { 'animation-duration': 8 + (l.i * 7) % 6 + 's', 'animation-delay': `-${(l.i * 37) % 100 / 10}s` } });
    beads.append(bead);
  }
  links[l.i] = { g, bead };
  return g;
}

// labels beside the ring, in the order of their places, pushed apart and tied
// to their place by a line
const half = a => { a = near(a); return a > Math.PI ? a - TAU : a; };
function labels(list, { W, H, CX, CY, out, pt }) {
  const res = [], corner = 292, top = 26, hi = H - 62, sides = { 1: [], '-1': [] }, tall = l => under(l.n) ? LAB : 24;
  const need = (g, flat) => g.reduce((a, l) => a + (flat ? 24 : tall(l)), 0), room_ = hi - top + 30;
  for (const l of list) sides[Math.cos(l.a) > 0 ? 1 : -1].push(l);
  for (let k = 0; k < 12; k++) { // labels near the top and the bottom can go either way
    const from = need(sides[1]) > need(sides[-1]) ? 1 : -1, a = sides[from], b = sides[-from];
    if (need(a) <= room_ || need(a) - need(b) < 2 * LAB) break; // enough room as it is
    const l = a.reduce((x, y) => Math.abs(Math.cos(y.a)) < Math.abs(Math.cos(x.a)) ? y : x);
    if (Math.abs(Math.cos(l.a)) > .3) break;
    a.splice(a.indexOf(l), 1); b.push(l);
  }
  for (const side of [1, -1]) {
    const flat = need(sides[side]) > room_, rr = out + 22; // the name beside the address instead of below it
    const g = sides[side].map(l => {
      const turn = side > 0 ? half(l.a) : half(Math.PI - l.a), over = Math.max(0, Math.abs(turn) - Math.PI / 2), b = under(l.n), wa = measure(title(l.n), `700 17px ${F}`), wb = b ? measure(b, `400 14px ${F}`) : 0;
      return { ...l, side, turn, flat, lo: top, want: CY + Math.sign(turn) * (rr * Math.sin(Math.min(Math.abs(turn), Math.PI / 2)) + over * 60), w: flat && b ? wa + 8 + wb : Math.max(wa, wb) };
    }).sort((a, b) => a.turn - b.turn);
    // beside the widest part of the ring that the lines of a label pass
    const across = l => { const b = under(l.n) && !flat, a0 = l.y - (b ? 15 : 9) - CY, a1 = l.y + (b ? 19 : 9) - CY, yy = a0 < 0 && a1 > 0 ? 0 : Math.min(Math.abs(a0), Math.abs(a1)), r = out + 18; return CX + side * Math.max(Math.sqrt(Math.max(0, r * r - Math.min(yy * yy, r * r * .985))), side * (pt(l.a, out + 8)[0] - CX) * .6, 14); };
    const step = (a, b) => flat ? 24 : (under(a.n) ? 21 : 10) + (under(b.n) ? 16 : 10) + 4;
    for (let round = 0; round < 6; round++) {
      settle(g, step, hi);
      const l = g.find(l => l.lo < 90 && l.y < 92 && (side > 0 ? across(l) + 8 + l.w > W - corner : across(l) - 8 - l.w < corner));
      if (!l) break;
      l.lo = 98; // not over the words in the corner
    }
    for (const l of g) res.push({ ...l, x: across(l) });
  }
  return res;
}
// Every label as near as possible to where it wants to be: neighbours that
// would touch move together.
function settle(g, step, hi) {
  let G = 0;
  const steps = g.map((l, i) => i ? step(g[i - 1], l) : 0), all = steps.reduce((a, b) => a + b, 0), lowest = g.length ? Math.max(...g.map(l => l.lo)) : 0;
  const f = Math.min(1, (hi - lowest) / Math.max(1, all)), at = steps.map(s => (G += s * f)), pools = [];
  g.forEach((l, i) => {
    let p = { sum: l.want - at[i], n: 1 };
    while (pools.length && pools.at(-1).sum / pools.at(-1).n > p.sum / p.n) { const q = pools.pop(); p = { sum: p.sum + q.sum, n: p.n + q.n }; }
    pools.push(p);
  });
  let i = 0, low = -Infinity;
  for (const p of pools) for (let k = 0; k < p.n; k++, i++) { low = Math.max(low, g[i].lo - at[i]); g[i].y = Math.min(Math.max(p.sum / p.n, low), hi - G) + at[i]; }
}
function label(L, { W, pt, out }) {
  const [ex, ey] = pt(L.a, L.from ?? out + 5), tx = L.x + L.side * 8, bendX = L.x - L.side * 4, a = title(L.n), b = under(L.n);
  const free = Math.max(60, (L.side > 0 ? W - tx : tx) - 14), at = L.side > 0 ? 'start' : 'end';
  const line = svg('path', { d: `M${r1(ex)} ${r1(ey)}L${r1(bendX)} ${r1(L.y)}H${r1(tx - L.side * 5)}`, fill: 'none', stroke: T.ink2, 'stroke-opacity': .7, 'stroke-width': 1.3 });
  if (L.flat && b) {
    const wa = Math.min(free, measure(a, `700 17px ${F}`)), left = free - wa - 8, small = left > 40 ? cut(b, `400 14px ${F}`, left) : '', big = svg('tspan', { 'font-size': 17, 'font-weight': 700, fill: T.ink }, cut(a, `700 17px ${F}`, free)), rest = small && svg('tspan', { dx: 8, 'font-size': 14, fill: T.ink2 }, small);
    return [line, svg('text', { x: r1(tx), y: r1(L.y + 5), 'text-anchor': at }, L.side > 0 ? [big, rest] : rest ? [svg('tspan', { 'font-size': 14, fill: T.ink2 }, small), svg('tspan', { dx: 8, 'font-size': 17, 'font-weight': 700, fill: T.ink }, cut(a, `700 17px ${F}`, free))] : big)];
  }
  return [line, svg('text', { x: r1(tx), y: r1(L.y + (b ? -1 : 5)), 'text-anchor': at, 'font-size': 17, 'font-weight': 700, fill: T.ink }, cut(a, `700 17px ${F}`, free)),
    b && svg('text', { x: r1(tx), y: r1(L.y + 16), 'text-anchor': at, 'font-size': 14, fill: T.ink2 }, cut(b, `400 14px ${F}`, free))];
}

// ---- order around the ring

function seeded(seed) { return () => (seed = (seed * 16807) % 2147483647) / 2147483647; }

// Few crossings, short ways, sources to the left and destinations to the right.
// The number of tries is fixed, so the same question always gives the same ring.
function around(n, pairs, role, ms = 400) {
  const at = new Array(n), cost = o => {
    o.forEach((x, i) => { at[x] = i; });
    let c = 0;
    for (let i = 0; i < pairs.length; i++) {
      const p = pairs[i]; let a = at[p.a], b = at[p.b]; if (a > b) [a, b] = [b, a];
      const d = Math.min(b - a, n - b + a); c += p.w * d / n * 1.2;
      for (let j = i + 1; j < pairs.length; j++) { const q = pairs[j], u = at[q.a], v = at[q.b]; if (u === a || u === b || v === a || v === b) continue; if ((u > a && u < b) !== (v > a && v < b)) c += Math.min(p.w, q.w) * .5; }
    }
    for (let i = 0; i < n; i++) c += -role[o[i]] * Math.cos((i + .5) / n * TAU - Math.PI / 2) * 2.2;
    return c;
  };
  const rnd = seeded(11), idx = Array.from({ length: n }, (_, i) => i);
  let o = [...idx].sort((a, b) => role[b] - role[a] || a - b), c = cost(o), best = { o, c };
  if (n < 3) return o;
  const t0 = performance.now(), turns = clamp(Math.round(1.2e7 / (pairs.length ** 2 + 4 * n + 60)), 600, 12000);
  for (let turn = 0; turn < turns && (turn % 64 || performance.now() - t0 < ms); turn++) {
    const f = turn / turns;
    const a = o.slice(), len = rnd() < .3 ? 1 + Math.floor(rnd() * 3) : 1, i = Math.floor(rnd() * (n - len + 1)), part = a.splice(i, len);
    if (rnd() < .3) part.reverse();
    a.splice(Math.floor(rnd() * (a.length + 1)), 0, ...part);
    const d = cost(a);
    if (d < c || rnd() < Math.exp((c - d) / (3 * (1 - f) ** 2 + .02))) { o = a; c = d; if (c < best.c) best = { o, c }; }
  }
  return best.o;
}

// ---- pieces of the ring

function pieces(links, sc, many, d) { // ports of one host, busiest first; the rest share one piece
  const by = new Map();
  for (const l of links) { if (!by.has(l.p)) by.set(l.p, []); by.get(l.p).push(l); }
  let list = [...by].map(([p, ls]) => ({ ports: [p], links: ls, ok: ls.some(l => l.ok) }));
  list.sort((a, b) => Number(b.ok) - Number(a.ok) || b.links.length - a.links.length || sc.ports[a.ports[0]].port - sc.ports[b.ports[0]].port);
  if (list.length > many) { const rest = list.splice(many - 1); list.push({ ports: rest.flatMap(r => r.ports), links: rest.flatMap(r => r.links), ok: rest.some(r => r.ok) }); }
  return list.map(x => ({ kind: 'in', ...x, say: x.ports.map(p => here(sc, d, p)) }));
}
const pieceText = g => { const p = g.say[0]; return g.say.length > 1 ? '+' + int(g.say.reduce((a, x) => a + x.count, 0)) : p.kind === 'port' ? p.port + (p.proto === 'tcp' ? '' : '/' + p.proto) : p.kind === 'proto' ? p.app || p.proto : '+' + int(p.count); };

function plate(sc, g, G, r0, r1_, paint, i, host) { // a port on the ring
  const p = g.say[0], c = g.ports.length > 1 ? T.cats.other[0] : paint.color('orbit', sc.ports[g.ports[0]]), m = (g.a0 + g.a1) / 2, [x, y] = G.pt(m, (r0 + r1_) / 2), text = pieceText(g), arc = (g.a1 - g.a0) * (r0 + r1_) / 2;
  let deg = near(m) * 180 / Math.PI, fs = text.length > 5 ? 13 : text.length > 4 ? 14.5 : 16;
  if (deg > 90 && deg < 270) deg -= 180;
  fs = Math.min(fs, arc * .72);
  while (fs > 9 && measure(text, `750 ${fs}px ${F}`) > r1_ - r0 - 6) fs -= .5;
  const flat = arc > 60 && r1_ - r0 >= 40, app = !flat || g.ports.length > 1 ? '' : p.kind === 'closed' ? 'closed' : p.kind === 'port' ? p.app || '' : '';
  const kids = [svg('path', g.ok ? { d: G.sector(g.a0, g.a1, r0, r1_), fill: c } : { d: G.sector(g.a0, g.a1, r0, r1_), fill: T.ground, stroke: c, 'stroke-width': 1.8, 'stroke-dasharray': '4 4' })];
  const ink = g.ok ? inkOn(c, T.deep) : T.ink;
  if (flat) {
    const word = p.kind === 'closed' ? int(p.count) : text, f2 = Math.min(17, 17 * (r1_ - r0 - 5) / measure(word, `750 17px ${F}`)), small = app && measure(app, `600 12px ${F}`) < r1_ - r0 - 4;
    kids.push(svg('text', { x: r1(x), y: r1(y + (small ? -1 : 6)), 'text-anchor': 'middle', 'font-size': r1(f2), 'font-weight': 750, fill: ink }, word), small && svg('text', { x: r1(x), y: r1(y + 13), 'text-anchor': 'middle', 'font-size': 12, 'font-weight': 600, fill: ink }, app));
  } else if (fs > 9) kids.push(svg('text', { x: r1(x), y: r1(y), dy: r1(fs * .33), transform: `rotate(${r1(deg)} ${r1(x)} ${r1(y)})`, 'text-anchor': 'middle', 'font-size': r1(fs), 'font-weight': 750, fill: ink }, text));
  const names = g.say.map(portLabel).join(', ');
  return { side: 'port', i: g.ports[0], only: g.say.length === 1 ? p.only : null, links: g.links.map(l => l.i), host, g: svg('g', { class: 'mark', tabindex: 0, role: 'button', 'aria-label': `Port ${names}${host ? ' on ' + title(host) : ''}` }, kids),
    tip: () => [el('strong', {}, names), host && el('div', {}, `on ${title(host)}`), !g.ok && el('div', { class: 'tip-bad' }, 'refused or no reply'),
      el('div', { class: 'tip-row' }, el('span', {}, 'Connections'), el('b', {}, int(g.links.reduce((a, l) => a + l.conns, 0)))), el('div', { class: 'tip-row' }, el('span', {}, 'Traffic'), el('b', {}, size(g.links.reduce((a, l) => a + l.bytes, 0))))] };
}

// lay pieces around the circle; every part is one host
const raw = (parts, u, m) => parts.map(p => p.segs.map(g => Math.max(g.kind === 'in' ? m : Math.min(m, 24), g.links.reduce((a, l) => a + l.k, 0) * u)));
const need = (parts, len) => len.flat().reduce((a, b) => a + b, 0) + parts.reduce((a, p) => a + (p.segs.length - 1) * SEG, 0) + parts.length * 9;
// as many ports one by one as the ring can show with their numbers
function split(make, R) {
  for (let many = 6; ; many--) { const parts = make(many); if (many < 3 || need(parts, raw(parts, .6, 17)) <= TAU * R) return parts; }
}
function place(parts, R, start, least, loose = 34) {
  let u = 4.1 * Math.min(1, R / 300), m = least, len, seg = SEG;
  const total = TAU * R;
  while (need(parts, len = raw(parts, u, m)) > total && (u > .3 || m > 9)) { if (u > (m > 17 ? 1.4 : m > 9 ? .55 : 0)) u *= .92; else m -= 1; } // thinner lines first, then shorter pieces
  const spare = () => (total - need(parts, len)) / parts.length + 9;
  if (spare() > loose) { // few hosts: longer pieces instead of wide gaps
    const sum = len.flat().reduce((a, b) => a + b, 0), f = Math.min(3.4, 1 + (spare() - loose) * parts.length / sum);
    len = len.map(l => l.map(x => x * f)); u *= Math.min(f, 2);
  }
  let gap = Math.max(3, spare());
  const full = len.flat().reduce((a, b) => a + b, 0) + parts.reduce((a, p) => a + (p.segs.length - 1) * SEG, 0) + parts.length * gap;
  if (full > total) { const f = total / full; len = len.map(l => l.map(x => x * f)); u *= f; gap *= f; seg *= f; } // it never runs into itself
  let s = 0;
  parts.forEach((p, i) => {
    p.a0 = start + s / R;
    p.segs.forEach((g, j) => { g.a0 = start + s / R; s += len[i][j]; g.a1 = start + s / R; s += seg; });
    s -= seg;
    p.a1 = start + s / R; p.mid = (p.a0 + p.a1) / 2;
    s += gap;
  });
  return u;
}
// inside a piece, lines leave in the order of where they go
function fan(g, u, R, angle, inward = 1) {
  const mid = (g.a0 + g.a1) / 2, width = g.links.reduce((a, l) => a + l.k, 0) * u, fit = Math.min(1, (g.a1 - g.a0) * R / Math.max(width, .001)), at = new Map();
  let q = mid - width * fit / R / 2;
  for (const l of [...g.links].sort((a, b) => inward * (near(mid - angle(a)) - near(mid - angle(b))))) { const w = l.k * u * fit / R; at.set(l.i, q + w / 2); q += w; }
  return at;
}

const corner = (x, side, icon, a, b) => svg('g', { 'pointer-events': 'none' }, icon, svg('text', { x, y: 42, 'text-anchor': side, 'font-size': 25, 'font-weight': 800, fill: T.ink }, a), svg('text', { x, y: 62, 'text-anchor': side, 'font-size': 14.5, fill: T.ink2 }, b));
function words(W, H, sc, defs) {
  const c = T.cats.web[0], out = [
    corner(82, 'start', svg('rect', { x: 24.9, y: 24.9, width: 44, height: 36, rx: 6, fill: 'none', stroke: T.ink2, 'stroke-width': 1.8 }), 'Source', 'hollow, opens the connection'),
    corner(W - 82, 'end', [svg('rect', { x: W - 70, y: 24, width: 46, height: 38, rx: 6, fill: c }), svg('text', { x: W - 47, y: 48.5, 'text-anchor': 'middle', 'font-size': 15.5, 'font-weight': 750, fill: T.deep }, '443')], 'Destination', 'solid, the ports it accepts on')];
  const legend = svg('g', { transform: `translate(24 ${H - 18})`, 'pointer-events': 'none' }), seen = sc.links.reduce((a, l) => Math.max(a, l.k), 1);
  let x = 0;
  defs.append(svg('linearGradient', { id: 'sample' }, svg('stop', { offset: 0, 'stop-color': c, 'stop-opacity': .12 }), svg('stop', { offset: 1, 'stop-color': c })));
  const put = text => { legend.append(svg('text', { x: x + 58, y: 5, 'font-size': 14.5, fill: T.ink2 }, text)); x += 58 + measure(text, `400 14.5px ${F}`) + 24; };
  for (const [k, text] of [[1, 'under 100 KB'], [3, 'under 10 MB'], [6, '1 GB and more']]) if (k === 1 || seen >= k - 1) {
    const w = k * 1.95;
    legend.append(svg('path', { d: `M${x} -.4L${x + 42} ${-w}V${w}L${x} .4Z`, fill: 'url(#sample)' }), svg('circle', { cx: x + 42, cy: 0, r: Math.max(2.8, w * .9), fill: T.ink }));
    put(text);
  }
  if (sc.links.some(l => !l.ok)) { legend.append(svg('path', { d: `M${x} 0h28`, stroke: c, 'stroke-opacity': .6, 'stroke-width': 2 }), svg('path', { d: `M${x + 28} -5l10 10m0 -10l-10 10`, stroke: T.ink, 'stroke-width': 2.2 })); put('refused or no reply'); }
  if (sc.ports.some(p => p.kind === 'port' && p.proto === 'udp') && x + 200 < W) legend.append(svg('text', { x: x + 4, y: 5, 'font-size': 14.5, fill: T.ink2 }, 'TCP unless marked udp'));
  return [...out, legend];
}

export function draw(sc, W, H, paint) {
  return sc.inward || sc.outward ? centred(sc, W, H, paint) : whole(sc, W, H, paint);
}

function whole(sc, W, H, paint) {
  const CX = W / 2, CY = (H - 22) / 2 + 2, R = Math.max(120, Math.min(CY - BAND - 30, W / 2 - BAND - 178)), G = geometry(CX, CY), defs = svg('defs'), links = [];
  let of;
  const parts = split(many => {
    const list = [], part = n => { let p = of.get(n.id); if (!p) { p = { n, segs: [], out: 0, in: 0, i: list.length }; of.set(n.id, p); list.push(p); } return p; };
    of = new Map();
    sc.src.forEach((n, i) => { const p = part(n), ls = sc.links.filter(l => l.s === i); p.src = i; p.out = ls.length; if (ls.length) p.segs.push({ kind: 'out', links: ls }); });
    sc.dst.forEach((n, i) => { const p = part(n), ls = sc.links.filter(l => l.d === i); p.dst = i; p.in = ls.length; p.node2 = n; p.segs.push(...pieces(ls, sc, many, i)); });
    return list;
  }, R);
  const pairs = new Map();
  for (const l of sc.links) { const a = of.get(sc.src[l.s].id).i, b = of.get(sc.dst[l.d].id).i; if (a === b) continue; const k = Math.min(a, b) * 1000 + Math.max(a, b); pairs.set(k, { a, b, w: (pairs.get(k)?.w || 0) + 1 + l.k / 3 }); }
  const order = around(parts.length, [...pairs.values()], parts.map(p => (p.in - p.out) / Math.max(1, p.in + p.out))), ring = order.map(i => parts[i]);
  const u = place(ring, R, -Math.PI / 2 + .02, 26);
  const srcMid = l => of.get(sc.src[l.s].id).mid, dstMid = l => of.get(sc.dst[l.d].id).mid, from = new Map(), to = new Map();
  for (const p of ring) for (const g of p.segs) (g.kind === 'out' ? fan(g, u, R, dstMid) : fan(g, u, R, srcMid)).forEach((a, i) => (g.kind === 'out' ? from : to).set(i, a));
  const comets = svg('g'), beads = svg('g', { class: 'beads', fill: 'none', stroke: '#ffffff', 'stroke-width': 4, 'stroke-linecap': 'round', 'pointer-events': 'none' });
  for (const l of [...sc.links].sort((a, b) => b.k - a.k)) {
    const a = from.get(l.i), b = to.get(l.i), rr = R - 7, pull = 1 - Math.min(1, gapOf(a, b) / 2.2) ** .75 * .96;
    comets.append(comet(l, bezier([G.pt(a, rr), G.pt(a, rr * (pull * .72 + .03)), G.pt(b, rr * (pull * .72 + .03)), G.pt(b, rr - 3)]), Math.min(l.k * u, 26), paint.color('orbit', sc.ports[l.p]), defs, links, beads, .62));
  }
  const marks = [], body = svg('g');
  const spot = labels(ring.map(p => ({ a: p.mid, n: p.node2 || p.n, p, from: R + BAND + (isNet(p.n) ? 12 : 5) })), { W, H, CX, CY, out: R + BAND, pt: G.pt });
  const add = (m, ...kids) => { m.g ||= svg('g', { class: 'mark', tabindex: 0, role: 'button', 'aria-label': m.label }, kids); marks.push(m); body.append(m.g); return m; };
  for (const p of ring) {
    if (isNet(p.n)) body.append(svg('path', { d: G.arc(p.a0 + .01, p.a1 - .01, R + BAND + 4.5) + G.arc(p.a0 + .03, p.a1 - .03, R + BAND + 8.5), fill: 'none', stroke: T.ink2, 'stroke-width': 1.6, 'stroke-opacity': .8, 'pointer-events': 'none' }));
    for (const g of p.segs) {
      if (g.kind === 'out') add({ side: 'src', i: p.src, label: `Source ${title(p.n)}` }, svg('path', { d: G.sector(g.a0, g.a1, R, R + BAND), fill: T.ground, stroke: T.ink2, 'stroke-width': 1.8 }));
      else add(plate(sc, g, G, R, R + BAND, paint, 0, p.node2));
    }
    const side = p.dst !== undefined ? 'dst' : 'src', all = sc.links.filter(l => l.s === p.src || l.d === p.dst).map(l => l.i);
    add({ side, i: side === 'dst' ? p.dst : p.src, links: all, label: `${side === 'dst' ? 'Destination' : 'Source'} ${title(p.n)}`, tip: p.dst !== undefined && p.src !== undefined ? () => [...markTip(sc, 'dst', p.dst), el('div', { class: 'tip-row' }, el('span', {}, 'Connections opened'), el('b', {}, int(sc.src[p.src].conns)))] : null }, label(spot.find(s => s.p === p), { W, pt: G.pt, out: R + BAND }));
  }
  const root = svg('svg', { xmlns: 'http://www.w3.org/2000/svg', width: W, height: H, viewBox: `0 0 ${W} ${H}`, 'font-family': F, role: 'group', 'aria-label': 'Who connects to whom, drawn on a ring' }, defs, comets, beads, body, words(W, H, sc, defs));
  return { root, links, marks, hero: null };
}

function centred(sc, W, H, paint) {
  const inward = sc.inward, CX = W / 2, CY = (H - 22) / 2 + 2, band = inward ? 24 : BAND, R = Math.max(150, Math.min(CY - band - 28, W / 2 - band - 178)), G = geometry(CX, CY), defs = svg('defs'), links = [], marks = [];
  const r0 = clamp(R * .36, 66, 100), comets = svg('g'), body = svg('g'), beads = svg('g', { class: 'beads', fill: 'none', stroke: '#ffffff', 'stroke-width': 4, 'stroke-linecap': 'round', 'pointer-events': 'none' });
  const add = (m, ...kids) => { m.g ||= svg('g', { class: 'mark', tabindex: 0, role: 'button', 'aria-label': m.label }, kids); marks.push(m); body.append(m.g); };
  const outer = inward ? sc.src : sc.dst, end = l => inward ? l.s : l.d;
  let parts, u, inner = null;
  const lists = outer.map((_, i) => sc.links.filter(l => end(l) === i));
  if (inward) {
    // ports close the circle around the host, in the order of the list
    const r1_ = r0 + 7, r2 = r1_ + 46, mid = (r1_ + r2) / 2, ps = sc.ports.map((p, i) => ({ kind: 'in', ports: [i], say: [p], links: sc.links.filter(l => l.p === i), ok: p.st === 'open' })), raw = ps.map(g => Math.max(30, 16 + 9 * Math.sqrt(g.links.length)));
    const free = TAU * mid - ps.length * 4, sum = raw.reduce((a, b) => a + b, 0);
    let s = 0;
    ps.forEach((g, i) => { const len = ps.length === 1 ? free * .86 : raw[i] / sum * free; g.a0 = -Math.PI / 2 - (ps.length === 1 ? len / mid / 2 : 0) + s / mid; s += len; g.a1 = -Math.PI / 2 - (ps.length === 1 ? len / mid / 2 : 0) + s / mid; s += 4; });
    inner = { r1: r1_, r2, ps };
    // sources go where their ports are
    const pull = lists.map(ls => { let x = 0, y = 0; for (const l of ls) { const g = ps[l.p], a = (g.a0 + g.a1) / 2; x += Math.cos(a) * l.k; y += Math.sin(a) * l.k; } return near(Math.atan2(y, x) + Math.PI / 2); });
    const single = lists.map((ls, i) => ({ i, a: pull[i], w: ls.reduce((a, l) => a + l.k, 0) })).sort((a, b) => a.a - b.a || b.w - a.w);
    // inside one port, heavy sources in the middle would hide the others: keep them alternating
    parts = single.map(x => ({ n: outer[x.i], o: x.i, segs: [{ kind: 'out', links: lists[x.i] }] }));
    // turn the ring so that the way in is as straight as possible
    let best = null;
    for (let k = 0; k < parts.length; k++) {
      let c = 0;
      parts.forEach((p, i) => { const a = (i + .5 + k) / parts.length * TAU; for (const l of p.segs[0].links) { const g = ps[l.p], at = near((g.a0 + g.a1) / 2 + Math.PI / 2), half = (g.a1 - g.a0) / 2; c += Math.max(0, gapOf(a, at) - half * .8) ** 2 * (1 + l.k / 3); } });
      if (!best || c < best.c) best = { c, k };
    }
    u = place(parts, R, -Math.PI / 2 + (best ? best.k / parts.length * TAU : 0), 22);
  } else {
    parts = split(many => outer.map((n, i) => ({ n, o: i, segs: pieces(lists[i], sc, many, i) })), R);
    const first = p => sc.ports[p.segs[0].ports[0]];
    parts.sort((a, b) => first(a).port - first(b).port || b.n.bytes - a.n.bytes);
    u = place(parts, R, -Math.PI / 2 + .02, 26);
  }
  const angleOf = new Map(parts.map(p => [p.o, p.mid])), a1 = new Map(), a2 = new Map();
  if (inward) {
    for (const p of parts) fan(p.segs[0], u, R, l => (inner.ps[l.p].a0 + inner.ps[l.p].a1) / 2).forEach((a, i) => a1.set(i, a));
    for (const g of inner.ps) fan(g, u, (inner.r1 + inner.r2) / 2, l => angleOf.get(l.s), 1).forEach((a, i) => a2.set(i, a));
    for (const g of inner.ps) { // sources around a port arrive in the same order as they sit
      const m = (g.a0 + g.a1) / 2, ls = [...g.links].sort((x, y) => near(angleOf.get(x.s) - m + Math.PI) - near(angleOf.get(y.s) - m + Math.PI)), half = (g.a1 - g.a0) / 2 * .84;
      ls.forEach((l, i) => a2.set(l.i, ls.length === 1 ? clamp(m + (near(angleOf.get(l.s) - m + Math.PI) - Math.PI) * .5, m - half * .6, m + half * .6) : m - half + 2 * half * i / (ls.length - 1)));
    }
  } else for (const p of parts) for (const g of p.segs) fan(g, u, R, () => 0).forEach((a, i) => a1.set(i, a));
  for (const l of [...sc.links].sort((a, b) => b.k - a.k)) {
    const col = paint.color('orbit', sc.ports[l.p]);
    const a = a1.get(l.i), curve = inward ? swirl(G, a, a2.get(l.i), R - 5, inner.r2 + 5) : swirl(G, a, a, r0 + 6, R - 9);
    comets.append(comet(l, curve, Math.min(l.k * u, inward ? 15 : 24), col, defs, links, beads, inward ? .86 : .8));
  }
  // the host in the middle
  const f = sc.focus, solid = inward, c1 = solid ? T.deep : T.ink, c2 = solid ? T.deep2 : T.ink2, head = f.own ? f.name : f.addr, sub = f.own ? f.addr : f.name, room_ = r0 * 1.78;
  let fs = 24; while (fs > 11 && measure(head, `800 ${fs}px ${F}`) > room_) fs -= .5;
  const text = [svg('text', { x: CX, y: r1(CY + (sub || f.here ? 0 : 7)), 'text-anchor': 'middle', 'font-size': fs, 'font-weight': 800, fill: c1 }, cut(head, `800 ${fs}px ${F}`, room_))];
  if (sub) text.push(svg('text', { x: CX, y: r1(CY + 21), 'text-anchor': 'middle', 'font-size': 14, fill: c2 }, cut(sub, `400 14px ${F}`, room_ * .94)));
  if (f.here) text.push(svg('text', { x: CX, y: r1(CY + (sub ? 39 : 21)), 'text-anchor': 'middle', 'font-size': 13, fill: c2 }, 'captured here'));
  text.push(svg('text', { x: CX, y: r1(CY - 27), 'text-anchor': 'middle', 'font-size': 14, 'font-weight': 600, fill: c2 }, plural(inward ? sc.g.totals.srcs : sc.g.totals.dsts, inward ? 'source' : 'destination')));
  add({ side: inward ? 'dst' : 'src', i: 0, label: `${inward ? 'Destination' : 'Source'} ${head}` }, svg('circle', { cx: CX, cy: r1(CY), r: r1(r0), fill: solid ? T.ink : T.ground, stroke: solid ? 'none' : T.ink, 'stroke-width': 2.4 }), text);
  if (inward) for (const g of inner.ps) add(plate(sc, g, G, inner.r1, inner.r2, paint, 0, null));
  const spot = labels(parts.map(p => ({ a: p.mid, n: p.n, p, from: R + band + (isNet(p.n) ? 12 : 5) })), { W, H, CX, CY, out: R + band, pt: G.pt });
  for (const p of parts) {
    if (isNet(p.n)) body.append(svg('path', { d: G.arc(p.a0 + .01, p.a1 - .01, R + band + 4.5) + G.arc(p.a0 + .03, p.a1 - .03, R + band + 8.5), fill: 'none', stroke: T.ink2, 'stroke-width': 1.6, 'stroke-opacity': .8, 'pointer-events': 'none' }));
    const lab = label(spot.find(s => s.p === p), { W, pt: G.pt, out: R + band });
    if (inward) add({ side: 'src', i: p.o, label: `Source ${title(p.n)}` }, svg('path', { d: G.sector(p.segs[0].a0, p.segs[0].a1, R, R + band), fill: T.ground, stroke: T.ink2, 'stroke-width': 1.8 }), lab);
    else { for (const g of p.segs) add(plate(sc, g, G, R, R + band, paint, 0, p.n)); add({ side: 'dst', i: p.o, label: `Destination ${title(p.n)}` }, lab); }
  }
  const root = svg('svg', { xmlns: 'http://www.w3.org/2000/svg', width: W, height: H, viewBox: `0 0 ${W} ${H}`, 'font-family': F, role: 'group', 'aria-label': inward ? `Who connects to ${head}` : `Where ${head} connects to` }, defs, comets, beads, body, words(W, H, sc, defs));
  return { root, links, marks, hero: { side: inward ? 'dst' : 'src', i: 0 } };
}
