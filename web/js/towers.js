// Towers: sources are open pads in front, destinations are towers behind them
// with one coloured storey per open port. Cables run along the floor and rise
// to the storey they reach.

import { svg, el, r1, cut, clamp, measure, plural, int, size } from './util.js';
import { LOOKS, inkOn, shade } from './looks.js';
import { title, second, under, isNet, here, portName, portLabel, untangle } from './scene.js';

const T = LOOKS.towers, F = T.font, U = 34, C = Math.cos(Math.PI / 6), TAG = 35;

export function room(W, H, focus) {
  const down = Math.floor((H - 46 - 250) / 38) + 1;
  if (focus === 'in') return { src: clamp(Math.min(down + 1, Math.floor((W - 560) / 65) + 1), 5, 18), ports: clamp(Math.floor((H - 190) / 34), 4, 12), dst: 3 };
  if (focus === 'out') return { src: 3, ports: 16, dst: clamp(Math.min(down, Math.floor((W - 560) / 65) + 1), 5, 16) };
  const n = clamp(Math.min(down, Math.floor((W - 590) / 65) + 1), 5, 16);
  return { src: n, ports: 16, dst: n };
}

const P = (x, y, z = 0) => [(x + y) * U * C, (x - y) * U * .5 - z];
const face = pts => 'M' + pts.map(p => p.map(r1).join(' ')).join('L') + 'Z';
const wide = l => 1.6 + l.k * .75, MOST = 6;

export function draw(sc, W, H, paint) {
  const { inward, outward } = sc, order = untangle(sc, { portsFixed: true }), ns = sc.src.length, nd = sc.dst.length;
  const FW = inward ? 4.9 : 1.92, FD = inward ? 3.2 : 1.5, h = FW / 2, e = FD / 2, D = inward ? 8.6 : 8.3;

  // storeys of every tower: refused ports on top, the busiest at the bottom
  const towers = sc.dst.map((n, d) => {
    const by = new Map();
    for (const l of sc.links) if (l.d === d) { if (!by.has(l.p)) by.set(l.p, []); by.get(l.p).push(l); }
    let list = [...by].map(([p, links]) => ({ ports: [p], links, ok: links.some(l => l.ok) }));
    if (inward) list.sort((a, b) => Number(b.ok) - Number(a.ok) || b.ports[0] - a.ports[0]); // reads like the list, from the top down
    else list.sort((a, b) => Number(b.ok) - Number(a.ok) || b.links.length - a.links.length || sc.ports[a.ports[0]].port - sc.ports[b.ports[0]].port);
    if (!inward && list.length > MOST) { const rest = list.splice(MOST - 1); list.push({ ports: rest.flatMap(r => r.ports), links: rest.flatMap(r => r.links), ok: rest.some(r => r.ok) }); }
    return list.map(x => ({ ...x, say: x.ports.map(p => here(sc, d, p)) }));
  });
  // Low towers stand far away and high ones near, like a skyline; sources line up with where they connect.
  if (!inward) {
    const pos = positions => { const p = []; positions.forEach((x, i) => { p[x] = i; }); return p; }, was = pos(order.d);
    order.d.sort((a, b) => towers[a].length - towers[b].length || was[a] - was[b]);
    const p = pos(order.d), mean = order.s.map(s => { let v = 0, w = 0; for (const l of sc.links) if (l.s === s) { v += p[l.d] * l.k; w += l.k; } return { s, v: w ? v / w : 0 }; });
    order.s = mean.sort((a, b) => a.v - b.v || a.s - b.s).map(x => x.s);
  }

  const names = side => Math.max(0, ...sc[side].map(x => Math.max(measure(title(x), `700 15px ${F}`), measure(under(x), `400 12.5px ${F}`)))) + 22;
  const tagS = clamp(names('src'), 60, 178), tagD = clamp(names('dst'), 60, 190), tall = Math.max(1, ...towers.map(t => t.length)), area = [20, 14, W - 20, H - 42], aw = area[2] - area[0], ah = area[3] - area[1];
  const SH = inward ? clamp((ah - 210) / tall, 27, 48) : 26, sign = inward ? 78 : TAG + 3, sx = [], dx = [];

  // Neighbours stand as far apart as the stage allows. Both rows have the same
  // length, and a single tower stands where the scene fits best.
  const left = outward ? 330 : tagS + 36, spanMax = Math.min((aw - D * U * C - left - (inward ? 40 : tagD)) / (U * C), (ah - (inward ? 90 : outward ? 150 : 250)) / (U * .5)), grid2 = n => n < 2 ? 0 : clamp(spanMax / (n - 1), 2.14, 3.6);
  let stepS = grid2(ns), stepD = grid2(nd), shift = 0;
  if (!inward && !outward) { const span = Math.max(stepS * (ns - 1), stepD * (nd - 1)); if (nd > 1) stepD = clamp(span / (nd - 1), stepD, 6.4); if (ns > 1) stepS = clamp(span / (ns - 1), stepS, 5); }
  order.s.forEach((x, i) => { sx[x] = (i - (ns - 1) / 2) * stepS; });
  // A sign stands just above its tower, or higher when a tower or a sign in front would cover it.
  const lift = [], signW = sc.dst.map(x => Math.min(tagD, Math.max(measure(title(x), `700 15px ${F}`), measure(under(x), `400 12.5px ${F}`)) + 22)), signAt = d => lift[d];
  const raise = row => {
    const front = [];
    for (const d of [...row].reverse()) {
      const i = row.indexOf(d), X = (i - (nd - 1) / 2) * stepD * U * C, Y = (i - (nd - 1) / 2) * stepD * U * .5, top = towers[d].length * SH;
      let z = top + (inward ? 24 : 26);
      for (let hit = !inward; hit;) { const a = [X - 3, Y - z - TAG - 8, X + signW[d] + 6, Y - z + 6]; hit = front.some(b => a[0] < b[2] && a[2] > b[0] && a[1] < b[3] && a[3] > b[1]); if (hit) z += 4; }
      lift[d] = z;
      front.push([X - h * U * C - 4, Y - top - 24, X + h * U * C + 4, Y + 30], [X - 3, Y - z - TAG - 5, X + signW[d] + 6, Y - z + 6], [X - 2, Y - z, X + 2, Y - top]);
    }
  };
  raise(order.d);
  { // slide the towers along the floor until nothing has to shrink; the way there gets flatter
    const low = Math.max(...sx) * U * .5 + (outward ? 60 : 30), back = Math.min(...sx) * U * C - left - 30, at0 = i => (i - (nd - 1) / 2) * stepD;
    let best = null;
    for (let x = 0; x <= 16; x += .25) {
      let top = Math.min(...sx) * U * .5 - 40, bottom = low, right = Math.max(...sx) * U * C + 60;
      order.d.forEach((d, i) => {
        const X = at0(i) + x;
        top = Math.min(top, (X - D) * U * .5 - lift[d] - sign); bottom = Math.max(bottom, (X - D + h + e) * U * .5 + 4);
        right = Math.max(right, (X + D + h + e) * U * C, (X + D) * U * C + (inward ? 130 : signW[d]));
      });
      const k = Math.min(1, aw / (right - back), ah / (bottom - top));
      if (!best || k > best.k + .004) best = { x, k };
    }
    shift = best.x;
  }
  order.d.forEach((x, i) => { dx[x] = shift + (i - (nd - 1) / 2) * stepD; });

  // where lines leave and arrive
  const at = sc.links.map(() => ({})), q = outward ? 1.5 : .8;
  sc.src.forEach((_, s) => { const ls = sc.links.filter(l => l.s === s).sort((a, b) => dx[a.d] - dx[b.d] || a.p - b.p); ls.forEach((l, i) => { at[l.i].s = ls.length > 1 ? (i / (ls.length - 1) - .5) * (outward ? 2.4 : 1.1) : 0; }); });
  towers.forEach((t, d) => t.forEach((st, lev) => {
    st.z = lev * SH; const ls = [...st.links].sort((a, b) => sx[a.s] - sx[b.s]);
    ls.forEach((l, i) => { at[l.i].z = st.z + (SH - 2) / 2 + (ls.length > 1 ? (.5 - i / (ls.length - 1)) * (SH - 12) : 0); });
  }));

  const defs = svg('defs'), floor = svg('g'), blocks = svg('g'), cables = svg('g', { fill: 'none' }), beads = svg('g', { class: 'beads', fill: 'none', stroke: '#fff', 'stroke-width': 4.2, 'stroke-linecap': 'round', 'pointer-events': 'none' }), digits = svg('g'), pads = svg('g'), flags = svg('g');
  const links = [], marks = [], box = [1e9, 1e9, -1e9, -1e9], grow = (x, y) => { box[0] = Math.min(box[0], x); box[1] = Math.min(box[1], y); box[2] = Math.max(box[2], x); box[3] = Math.max(box[3], y); };
  const things = [], solid = (x0, y0, x1, y1) => { things.push([x0, y0, x1, y1]); grow(x0, y0); grow(x1, y1); };
  const add = (m, parent, ...kids) => { m.g = svg('g', { class: 'mark', tabindex: 0, role: 'button', 'aria-label': m.label }, kids); marks.push(m); parent.append(m.g); return m; };

  const strip = (xs, w, y, d, fill) => { const a = Math.min(...xs) - w, b = Math.max(...xs) + w; floor.append(svg('path', { d: face([P(a, y - d), P(b, y - d), P(b, y + d), P(a, y + d)]), fill })); };
  strip(sx, outward ? 2.3 : 1.7, 0, q + .4, '#e6edf1');
  strip(dx, h + .8, D, e + .55, '#c3d0d9');

  for (const d of order.d) { // far to near
    const x = dx[d], node = sc.dst[d], t = towers[d];
    t.forEach(st => {
      const p = st.say[0], more = st.ports.length > 1, c = more ? T.cats.other[0] : paint.color('towers', sc.ports[st.ports[0]]), z0 = st.z, z1 = z0 + SH - 2;
      const A = [P(x - h, D - e, z0), P(x + h, D - e, z0), P(x + h, D - e, z1), P(x - h, D - e, z1)], B = [P(x + h, D - e, z0), P(x + h, D + e, z0), P(x + h, D + e, z1), P(x + h, D - e, z1)], O = [P(x - h, D - e, z1), P(x + h, D - e, z1), P(x + h, D + e, z1), P(x - h, D + e, z1)];
      const labels = st.say.map(portLabel).join(', ');
      const m = add({ side: 'port', i: st.ports[0], only: more ? null : p.only, links: st.links.map(l => l.i), host: inward ? null : node, label: `Port ${labels} on ${title(node)}`,
        tip: () => [el('strong', {}, labels), el('div', {}, `on ${title(node)}`), !st.ok && el('div', { class: 'tip-bad' }, 'refused or no reply'), p.ver && !more && el('div', {}, p.ver), el('div', { class: 'tip-row' }, el('span', {}, 'Connections'), el('b', {}, int(st.links.reduce((a, l) => a + l.conns, 0)))), el('div', { class: 'tip-row' }, el('span', {}, 'Traffic'), el('b', {}, size(st.links.reduce((a, l) => a + l.bytes, 0))))] }, blocks,
      st.ok ? [svg('path', { d: face(A), fill: c }), svg('path', { d: face(B), fill: shade(c, -.26) }), svg('path', { d: face(O), fill: shade(c, .5) })]
        : svg('g', { fill: T.ground, 'fill-opacity': .82, stroke: T.ink, 'stroke-width': 1.5, 'stroke-dasharray': '4 3', 'stroke-linejoin': 'round' }, svg('path', { d: face(O) }), svg('path', { d: face(A) }), svg('path', { d: face(B) })));
      const num = more ? '+' + int(st.say.reduce((a, x) => a + x.count, 0)) : p.kind === 'port' ? p.port + (p.proto === 'tcp' ? '' : '/' + p.proto) : p.kind === 'proto' ? p.app || p.proto : (inward ? portName(p) : '+' + int(p.count));
      const [a, b] = P(x, D - e, z0 + (SH - 2) / 2), fg = st.ok ? inkOn(c, T.ink) : T.ink, put = (dx_, dy, anchor, fs, w, text) => svg('text', { transform: `matrix(${r1(C * 1000) / 1000} .5 0 1 ${r1(a)} ${r1(b)})`, x: r1(dx_), y: r1(dy), 'text-anchor': anchor, 'font-size': fs, 'font-weight': w, fill: fg }, text);
      if (inward) {
        const half = h * U - 11, west = -half + 8, two = SH >= 38, srcs = plural(p.srcs, 'source'), word = p.kind === 'closed' || p.kind === 'more', fs = word ? 15 : SH >= 34 ? 24 : 19;
        const g = m.also = svg('g', { class: 'number', 'pointer-events': 'none' }, put(west, two && word ? -3 : fs * .34, 'start', fs, 800, num), two ? [p.app && !word && p.kind !== 'proto' && put(half, -2, 'end', 13.5, 700, cut(p.app, `700 13.5px ${F}`, 2 * half - measure(num, `800 ${fs}px ${F}`) - 18)), put(word ? west : half, 14, word ? 'start' : 'end', 13, 500, srcs)] : put(half, 5, 'end', 13, 600, srcs));
        digits.append(g);
      } else {
        const g = svg('text', { transform: `matrix(${r1(C * 1000) / 1000} .5 0 1 ${r1(a + 1)} ${r1(b)})`, y: 5.5, 'text-anchor': 'middle', 'font-size': num.length > 5 ? 12.5 : num.length > 4 ? 14.5 : 16.5, 'font-weight': 800, fill: fg, stroke: st.ok ? c : T.ground, 'stroke-width': 3.2, 'paint-order': 'stroke', 'stroke-linejoin': 'round', class: 'number', 'pointer-events': 'none' }, num);
        digits.append(g);
        m.also = g;
      }
    });
    // the sign on top
    const top = t.length * SH, [px, py] = P(x, D, top), [fx, fy] = P(x, D, signAt(d)), all = sc.links.filter(l => l.d === d).map(l => l.i);
    let kids;
    if (inward) {
      const f = sc.focus, head = f.own ? f.name : f.addr, sub = [f.own ? f.addr : f.name, f.here ? 'captured here' : ''].filter(Boolean).join(', ') || plural(sc.g.totals.srcs, 'source'), w = clamp(Math.max(measure(head, `800 21px ${F}`), measure(sub, `400 13.5px ${F}`)) + 30, 150, 300);
      kids = [svg('path', { d: `M${r1(px)} ${r1(py)}V${r1(fy)}`, stroke: T.ink, 'stroke-width': 2.4 }), svg('rect', { x: r1(fx - w / 2), y: r1(fy - 76), width: r1(w), height: 74, fill: T.ink, rx: 3 }), svg('text', { x: r1(fx), y: r1(fy - 56), 'text-anchor': 'middle', 'font-size': 13.5, 'font-weight': 700, fill: '#c5d2e2' }, 'Destination'),
        svg('text', { x: r1(fx), y: r1(fy - 31), 'text-anchor': 'middle', 'font-size': 21, 'font-weight': 800, fill: '#fff' }, cut(head, `800 21px ${F}`, w - 24)), svg('text', { x: r1(fx), y: r1(fy - 12), 'text-anchor': 'middle', 'font-size': 13.5, fill: '#c5d2e2' }, cut(sub, `400 13.5px ${F}`, w - 24))];
      solid(fx - w / 2, fy - 78, fx + w / 2, fy);
    } else {
      const a = title(node), b = under(node), w = signW[d];
      kids = [svg('path', { d: `M${r1(px)} ${r1(py)}V${r1(fy)}`, stroke: T.ink, 'stroke-width': 2 }), isNet(node) && svg('path', { d: `M${r1(fx + 4)} ${r1(fy + .5)}h${r1(w - 10)}M${r1(fx + 9)} ${r1(fy + 3.6)}h${r1(w - 20)}`, stroke: T.ink, 'stroke-width': 1.6 }),
        svg('rect', { x: r1(fx - 1), y: r1(fy - TAG - 3), width: r1(w), height: TAG, fill: T.ink, rx: 2 }), svg('text', { x: r1(fx + 9), y: r1(fy - (b ? 21.5 : 15)), 'font-size': 15, 'font-weight': 700, fill: '#fff' }, cut(a, `700 15px ${F}`, w - 18)), b && svg('text', { x: r1(fx + 9), y: r1(fy - 7.5), 'font-size': 12.5, fill: '#c5d2e2' }, cut(b, `400 12.5px ${F}`, w - 18))];
      solid(fx - 1, fy - TAG - 3, fx + w, fy);
    }
    add({ side: 'dst', i: d, links: all, label: `Destination ${title(node)} ${second(node)}` }, flags, kids);
    grow(...P(x + h, D - e, 0)); grow(...P(x + h, D + e, 0));
    things.push([P(x - h, D - e)[0], P(x, D, top)[1] - 20, P(x + h, D + e)[0], P(x, D)[1] + 20]);
  }

  for (const s of order.s) {
    const x = sx[s], node = sc.src[s], cells = [];
    if (isNet(node)) { // many hosts: a pad made of small ones
      const w = 2 * q / 3; for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) { const a = x - q + i * w, b = -q + j * w, k = .05; cells.push(svg('path', { d: face([P(a + k, b + k), P(a + w - k, b + k), P(a + w - k, b + w - k), P(a + k, b + w - k)]), fill: '#fff', stroke: T.ink, 'stroke-width': 1.5, 'stroke-linejoin': 'round' })); }
    } else cells.push(svg('path', { d: face([P(x - q, -q), P(x + q, -q), P(x + q, q), P(x - q, q)]), fill: '#fff', stroke: T.ink, 'stroke-width': 2.2, 'stroke-linejoin': 'round' }));
    const [lx, ly] = P(x - .2, -q - .1);
    let kids;
    if (outward) {
      const f = sc.focus, head = f.own ? f.name : f.addr, sub = [f.own ? f.addr : f.name, f.here ? 'captured here' : ''].filter(Boolean).join(', ') || plural(sc.g.totals.dsts, 'destination'), w = clamp(Math.max(measure(head, `800 21px ${F}`), measure(sub, `400 13.5px ${F}`)) + 30, 150, 300), rx = lx - w - 40, ry = ly - 18;
      kids = [svg('text', { x: r1(rx + 1), y: r1(ry - 8), 'font-size': 15, 'font-weight': 700, fill: T.ink }, 'Source'), svg('rect', { x: r1(rx), y: r1(ry), width: r1(w), height: 54, rx: 3, fill: T.ground, stroke: T.ink, 'stroke-width': 2.2 }), svg('path', { d: `M${r1(rx + w)} ${r1(ry + 27)}H${r1(lx - 12)}L${r1(lx - 2)} ${r1(ly + 2)}`, fill: 'none', stroke: T.ink, 'stroke-width': 2 }),
        svg('text', { x: r1(rx + w / 2), y: r1(ry + 25), 'text-anchor': 'middle', 'font-size': 21, 'font-weight': 800, fill: T.ink }, cut(head, `800 21px ${F}`, w - 24)), svg('text', { x: r1(rx + w / 2), y: r1(ry + 44), 'text-anchor': 'middle', 'font-size': 13.5, fill: T.ink2 }, cut(sub, `400 13.5px ${F}`, w - 24))];
      solid(rx, ry - 24, rx + w, ry + 56);
    } else {
      const a = title(node), b = under(node), w = Math.min(tagS, Math.max(measure(a, `700 15px ${F}`), measure(b, `400 12.5px ${F}`)) + 22), rx = lx - w - 34;
      kids = [svg('rect', { x: r1(rx), y: r1(ly - 8), width: r1(w), height: TAG, rx: 2, fill: T.ground, stroke: T.ink, 'stroke-width': 1.6 }), svg('path', { d: `M${r1(lx - 34)} ${r1(ly + 9.5)}H${r1(lx - 12)}L${r1(lx - 2)} ${r1(ly + 3)}`, fill: 'none', stroke: T.ink, 'stroke-width': 1.6 }),
        svg('text', { x: r1(rx + 10), y: r1(ly + (b ? 7 : 15)), 'font-size': 15, 'font-weight': 700, fill: T.ink }, cut(a, `700 15px ${F}`, w - 18)), b && svg('text', { x: r1(rx + 10), y: r1(ly + 21.5), 'font-size': 12.5, fill: T.ink2 }, cut(b, `400 12.5px ${F}`, w - 18))];
      solid(rx, ly - 8, rx + w, ly + 27);
    }
    add({ side: 'src', i: s, label: `Source ${title(node)} ${second(node)}` }, pads, cells, kids);
    grow(...P(x + q, -q)); grow(...P(x + q, q));
    things.push([P(x - q, 0)[0], P(x, 0)[1] - q * U * .6, P(x + q, 0)[0], P(x, 0)[1] + q * U * .6]);
  }

  for (const l of [...sc.links].sort((a, b) => b.k - a.k)) {
    const xs = sx[l.s] + at[l.i].s, z = at[l.i].z, xd = dx[l.d] - h + .02, y0 = .1, y1 = D - e, w = wide(l), col = paint.color('towers', sc.ports[l.p]), dk = shade(col, -.22);
    const a = P(xs, y0), t = P(xd, y1, z), b = P(xs, y0 + (y1 - y0) * (inward ? .5 : .62), 0), c = inward ? [t[0] - clamp((t[0] - a[0]) * .42, 40, 170), t[1] + 6] : P(xd, y1 - 1.9, z * .15);
    const ang = Math.atan2(t[1] - c[1], t[0] - c[0]), hd = 6 + w * .75, bs = [t[0] - Math.cos(ang) * hd, t[1] - Math.sin(ang) * hd], nx = -Math.sin(ang) * (w / 2 + 2.2), ny = Math.cos(ang) * (w / 2 + 2.2), id = 't' + l.i, d = `M${a.map(r1).join(' ')}C${b.map(r1).join(' ')} ${c.map(r1).join(' ')} ${bs.map(r1).join(' ')}`;
    defs.append(svg('linearGradient', { id, gradientUnits: 'userSpaceOnUse', x1: r1(a[0]), y1: r1(a[1]), x2: r1(t[0]), y2: r1(t[1]) }, svg('stop', { offset: 0, 'stop-color': dk, 'stop-opacity': .35 }), svg('stop', { offset: .5, 'stop-color': dk, 'stop-opacity': .9 }), svg('stop', { offset: 1, 'stop-color': dk })));
    const g = svg('g', { class: 'link' }, svg('path', { d, stroke: '#000', 'stroke-opacity': 0, 'stroke-width': Math.max(11, w + 6), 'pointer-events': 'stroke' }), svg('path', { d, stroke: `url(#${id})`, 'stroke-width': r1(w), 'stroke-dasharray': l.ok ? null : '6 5' }),
      svg('path', { d: `M${t.map(r1).join(' ')}L${r1(bs[0] + nx)} ${r1(bs[1] + ny)}L${r1(bs[0] - nx)} ${r1(bs[1] - ny)}Z`, fill: l.ok ? T.ink : '#fff', stroke: T.ink, 'stroke-width': 1 }));
    cables.append(g);
    let bead = null;
    if (beads.childNodes.length < 60) { bead = svg('path', { class: 'bead', d, pathLength: 100, 'stroke-dasharray': `0 ${r1(100 / Math.ceil(l.k / 3))}`, css: { 'animation-duration': 8 + (l.i * 7) % 6 + 's', 'animation-delay': `-${(l.i * 37) % 100 / 10}s` } }); beads.append(bead); }
    links[l.i] = { g, bead };
  }

  // Centre the scene, or as near to the middle as the words in the corners
  // allow; shrink it only when it cannot fit.
  const tellS = 'open pad, opens the connection', tellD = 'tower, one storey per open port', corners = [
    !outward && [14, H - 100, 120 + measure(tellS, `400 14.5px ${F}`), H - 44], !inward && [W - 118 - measure(tellD, `400 14.5px ${F}`), 14, W - 14, 90]].filter(Boolean);
  const bw = box[2] - box[0], bh = box[3] - box[1], most = Math.min(1, aw / bw, ah / bh);
  let put = null;
  for (let step = 0; step < 7 && !(put && put.hit === 0); step++) {
    const k = most * (1 - step * .025), fx = Math.max(0, aw - bw * k) / 2, fy = Math.max(0, ah - bh * k) / 2, x0 = (area[0] + area[2]) / 2 - (box[0] + box[2]) / 2 * k, y0 = (area[1] + area[3]) / 2 - (box[1] + box[3]) / 2 * k;
    for (let i = -8; i <= 8; i++) for (let j = -8; j <= 8; j++) {
      const mx = x0 + fx * i / 8, my = y0 + fy * j / 8, hit = things.reduce((a, b) => a + corners.reduce((c, w) => c + Math.max(0, Math.min(b[2] * k + mx, w[2]) - Math.max(b[0] * k + mx, w[0])) * Math.max(0, Math.min(b[3] * k + my, w[3]) - Math.max(b[1] * k + my, w[1])), 0), 0);
      const far = Math.hypot(mx - x0, my - y0);
      if (!put || hit < put.hit - .5 || hit < put.hit + .5 && k === put.k && far < put.far) put = { mx, my, k, hit, far };
    }
  }
  const { mx, my, k } = put;
  let grid = '';
  const reach = Math.ceil((W + H) / U / k) + 4;
  for (let i = -reach; i <= reach; i++) grid += `M${P(i, -reach).map(r1).join(' ')}L${P(i, reach).map(r1).join(' ')}M${P(-reach, i).map(r1).join(' ')}L${P(reach, i).map(r1).join(' ')}`;
  const world = svg('g', { transform: `translate(${r1(mx)} ${r1(my)})${k < 1 ? ` scale(${k.toFixed(3)})` : ''}` }, svg('path', { d: grid, stroke: '#cbd7df', fill: 'none' }), floor, blocks, cables, beads, digits, pads, flags);

  const c = T.cats.web[0], by = H - 74, legend = svg('g', { transform: `translate(24 ${H - 18})`, 'pointer-events': 'none' }), seen = sc.links.reduce((a, l) => Math.max(a, l.k), 1);
  let x = 0;
  const sample = (k_, text, no) => { const w = 1.6 + k_ * .75; legend.append(svg('path', { d: `M${x} 0h38`, stroke: shade(c, -.22), 'stroke-width': w, 'stroke-dasharray': no ? '6 5' : null }), svg('path', { d: `M${x + 47} 0L${x + 40 - w * .75} ${-w / 2 - 2.6}V${w / 2 + 2.6}Z`, fill: no ? '#fff' : T.ink, stroke: T.ink }), svg('text', { x: x + 56, y: 5, 'font-size': 14, fill: T.ink2 }, text)); x += 56 + measure(text, `400 14px ${F}`) + 24; };
  sample(1, 'under 100 KB'); if (seen >= 2) sample(3, 'under 10 MB'); if (seen >= 5) sample(6, '1 GB and more');
  if (sc.links.some(l => !l.ok)) sample(1, 'refused or no reply', true);
  if (!inward && x + 200 < W && sc.ports.some(p => p.kind === 'port' && p.proto === 'udp')) legend.append(svg('text', { x: x + 4, y: 5, 'font-size': 14, fill: T.ink2 }, 'TCP unless marked udp'));
  const words = svg('g', { 'pointer-events': 'none' }, outward ? null : [svg('path', { d: face([[24, by], [60, by - 21], [96, by], [60, by + 21]]), fill: '#fff', stroke: T.ink, 'stroke-width': 2.2, 'stroke-linejoin': 'round' }), svg('text', { x: 112, y: by - 1, 'font-size': 25, 'font-weight': 800, fill: T.ink }, 'Source'), svg('text', { x: 112, y: by + 19, 'font-size': 14.5, fill: T.ink2 }, tellS)],
    inward ? null : [svg('path', { d: `M${W - 94} 42l35 20v22l-35 -20Z`, fill: c }), svg('path', { d: `M${W - 59} 62l35 -20v22l-35 20Z`, fill: shade(c, -.26) }), svg('path', { d: `M${W - 94} 42l35 -20l35 20l-35 20Z`, fill: shade(c, .5) }), svg('text', { x: W - 110, y: 48, 'text-anchor': 'end', 'font-size': 25, 'font-weight': 800, fill: T.ink }, 'Destination'), svg('text', { x: W - 110, y: 68, 'text-anchor': 'end', 'font-size': 14.5, fill: T.ink2 }, tellD)]);
  const root = svg('svg', { xmlns: 'http://www.w3.org/2000/svg', 'data-scale': k.toFixed(2), width: W, height: H, viewBox: `0 0 ${W} ${H}`, 'font-family': F, role: 'group', 'aria-label': 'Sources as pads, destinations as towers with one storey per open port' }, defs, world, words, legend);
  return { root, links, marks, hero: inward ? { side: 'dst', i: 0 } : outward ? { side: 'src', i: 0 } : null };
}
