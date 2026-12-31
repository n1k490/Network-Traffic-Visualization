// Every IP: each address is a tag of its own, strung on the threads that lead
// to the ports it used. A box names the network, the rows beside it hold its
// addresses. The host and its ports stay in view while the tags scroll by.

import { el, svg, r1, clamp, cut, measure, int, plural, size, calm, seat } from './util.js';
import { LOOKS, inkOn } from './looks.js';
import { title, second, portName, portLabel, verdict } from './scene.js';
import { bend, part as split } from './threads.js';
import { svgText, png } from './print.js';

const M = 28, HEAD = 64, FOOT = 38, PAD = 8, SPACE = 11, GAP = 16, TOP = 10;
const SIZES = [{ fs: 13.5, tag: 24, row: 30 }, { fs: 12.5, tag: 21, row: 26.5 }, { fs: 11.5, tag: 18, row: 22.5 }];
const ROUND = { threads: 3, orbit: 8, towers: 2 };

const numeral = p => p.kind === 'port' ? String(p.port) : '';
const word = p => p.kind === 'port' ? p.app || '' : p.kind === 'proto' ? p.app || p.proto : portName(p);
const isOpen = u => u.s === 'open';
const onInk = T => T.dark ? [T.deep, T.deep2] : ['#ffffff', '#c5d2e2']; // text on what is solid

// what all addresses begin with, up to a dot or a colon
function shared(ips) {
  if (ips.length < 2) return '';
  const a = ips[0].a;
  let n = a.length;
  for (const x of ips) { let i = 0; while (i < n && x.a[i] === a[i]) i++; n = i; }
  return a.slice(0, Math.max(a.lastIndexOf('.', n - 1), a.lastIndexOf(':', n - 1)) + 1);
}
const box = (x, y, w, h, r) => `M${r1(x + r)} ${r1(y)}h${r1(w - 2 * r)}a${r} ${r} 0 0 1 ${r} ${r}v${r1(h - 2 * r)}a${r} ${r} 0 0 1 ${-r} ${r}h${r1(2 * r - w)}a${r} ${r} 0 0 1 ${-r} ${-r}v${r1(2 * r - h)}a${r} ${r} 0 0 1 ${r} ${-r}Z`;

// ---- where everything goes

// One host: networks below each other, and in each the addresses that used
// the same ports share their rows.
function plan(part, out, W, H, look, single) {
  const T = LOOKS[look], F = T.font, ports = part.ports, digit = look === 'threads' ? 'Handjet' : F;
  const plateW = clamp(W * .13, 148, 230), turn = clamp(W * .085, 84, 150);
  const gateW = clamp(Math.max(...ports.map(p => (numeral(p) ? measure(numeral(p), `700 34px ${digit}`) + 36 : 0) + 26 + Math.max(measure(word(p), `700 14px ${F}`), numeral(p) ? measure(plural(p.srcs, 'address', 'addresses'), `400 13px ${F}`) : 0))), 120, Math.max(196, W * .2));
  const sideW = M + plateW + gateW + turn, wallW = W - sideW, boxW = clamp(W * .108, 118, 176), boxX = out ? 22 : M, x0 = boxX + boxW + 22, room = wallW - x0 - (out ? M : 8);

  const alone = part.ips.filter(x => x.net < 0), groups = part.nets.map((n, i) => ({ node: n, ips: part.ips.filter(x => x.net === i) }));
  if (alone.length) groups.unshift({ node: null, ips: alone, name: groups.length ? 'Other hosts' : plural(alone.length, 'host'), more: groups.length ? plural(alone.length, 'host') : '' });
  for (const g of groups) {
    const by = new Map();
    g.kinds = [g.ips.filter(x => !x.a.includes(':')), g.ips.filter(x => x.a.includes(':'))].filter(l => l.length).map(l => { let long = '', wide = 0; for (const x of l) { const w = measure(x.a, `600 12.5px ${F}`); if (w > wide) { wide = w; long = x.a; } } return { common: shared(l), wide, long }; }); // long IPv6 addresses do not widen the others
    for (const x of g.ips) { const k = (x.a.includes(':') ? 6 : 4) + '|' + x.uses.map(u => u.p + (isOpen(u) ? '' : '!')).join(); if (!by.has(k)) by.set(k, []); by.get(k).push(x); }
    const mean = s => s.uses.reduce((a, u) => a + u.p, 0) / s.uses.length;
    g.sets = [...by.values()].map(ips => ({ ips, kind: g.kinds[ips[0].a.includes(':') ? g.kinds.length - 1 : 0], uses: ips[0].uses.map(u => ({ p: u.p, ok: isOpen(u) })) })).sort((a, b) => mean(a) - mean(b) || a.uses.length - b.uses.length || a.kind.wide - b.kind.wide);
  }
  let z, height;
  for (z of SIZES) { // the largest letters that fit without scrolling, or the smallest
    height = 2 * TOP + GAP * (groups.length - 1);
    for (const g of groups) {
      for (const k of g.kinds) {
        const whole = Math.ceil(measure(k.long, `600 ${z.fs}px ${F}`) * 1.02) + 2 * PAD, most = Math.max(room, 90);
        k.w = Math.min(whole, most); k.short = whole > most; k.cols = Math.max(1, Math.floor((room + SPACE) / (k.w + SPACE)));
        k.space = k.cols > 1 ? clamp((room - k.cols * k.w) / (k.cols - 1), SPACE, 24) : SPACE;
      }
      g.lines = g.sets.reduce((a, s) => a + Math.ceil(s.ips.length / s.kind.cols), 0);
      height += g.h = Math.max(g.lines * z.row - (z.row - z.tag), 42);
    }
    if (height <= H) break;
  }
  // a host by itself may take some room
  const least = Math.max(96, ports.length * 38 + 14, single ? Math.min(H, 240 + ports.length * 24) : 0), rows = [], used = ports.map(() => 0);
  let y = TOP + Math.max(0, (least - height) / 2);
  height = Math.max(height, least);
  for (const g of groups) {
    g.y = y;
    let at = y + (g.h - (g.lines * z.row - (z.row - z.tag))) / 2 + z.tag / 2;
    g.from = rows.length;
    for (const s of g.sets) for (let i = 0; i < s.ips.length; i += s.kind.cols) {
      rows.push({ y: at, g, w: s.kind.w, short: s.kind.short, step: s.kind.w + s.kind.space, common: s.kind.common, uses: s.uses.map(u => ({ ...u, slot: used[u.p]++ })), ips: s.ips.slice(i, i + s.kind.cols) });
      at += z.row;
    }
    g.to = rows.length;
    y += g.h + GAP;
  }
  return { part, out, look, T, F, digit, ports, groups, rows, used, z, height, W, wallW, sideW, turn, gateW, plateW, boxW, boxX, x0, round: ROUND[look] };
}
const tagX = (pl, row, i) => pl.x0 + i * row.step;
const lane = (pl, row, j) => (j - (row.uses.length - 1) / 2) * Math.min(3.2, (pl.z.tag - 5) / row.uses.length); // threads side by side in one row

// gates and the plate of the host, in a panel of this height
function panel(pl, h) {
  const n = pl.ports.length, free = h - 16, tight = clamp((free - 6 * (n - 1)) / n, 10, 44), want = pl.used.map(k => Math.max(tight, k * 3 + 12)), extra = want.reduce((a, w) => a + w - tight, 0), left = free - 6 * (n - 1) - n * tight;
  const hs = extra > left ? want.map(w => tight + (w - tight) * Math.max(0, left) / Math.max(1, extra)) : want, all = hs.reduce((a, b) => a + b, 0), gap = n > 1 ? clamp((free - all) / (n - 1), 2, 26) : 0;
  let y = (h - all - gap * (n - 1)) / 2;
  const gates = hs.map(k => { const g = { y, h: k }; y += k + gap; return g; }), a = gates[0].y - 12, b = gates[n - 1].y + gates[n - 1].h + 12, tall = clamp(b - a, Math.min(168, h - 8), h - 4);
  return { h, gates, plate: { y: clamp((a + b) / 2 - tall / 2, 2, h - 2 - tall), h: tall } };
}

// ---- drawing

// the threads between the rows and the gates; off is how far the rows have moved
function strands(pl, pn, off, keep) {
  const { out, turn, sideW } = pl, lines = pl.ports.map(() => ({ d: '', far: '', heads: '', rest: '' })), cross = [], xs = out ? sideW : 0, xg = out ? sideW - turn : turn - 9;
  for (const row of pl.rows) {
    const y0 = row.y + off;
    if (y0 < -180 || y0 > pn.h + 180) continue;
    row.uses.forEach((u, j) => {
      if (keep && !keep(row, u)) return;
      const a = y0 + lane(pl, row, j), g = pn.gates[u.p], b = g.y + 6 + (u.slot + .5) / pl.used[u.p] * (g.h - 12), l = lines[u.p], near = y0 > -pl.z.row && y0 < pn.h + pl.z.row, from = out ? [xg, b, xs, a] : [xs, a, xg, b];
      if (u.ok) {
        l[near ? 'd' : 'far'] += `M${r1(from[0])} ${r1(from[1])}${bend(...from)}`;
        if (near && !out) l.heads += `M${r1(xg)} ${r1(b - 3.2)}l8 3.2l-8 3.2Z`;
      } else {
        const c = split(...from, .55);
        l[near ? 'd' : 'far'] += `M${r1(from[0])} ${r1(from[1])}${c.d}`; l.rest += c.rest;
        if (near) cross.push(c.end);
      }
    });
  }
  return { lines, cross };
}
const crosses = (T, list) => { // where nobody answered; many crosses at one place are one
  let d = '', last = null;
  for (const [x, y] of list) { if (last && Math.hypot(x - last[0], y - last[1]) < 9) continue; last = [x, y]; d += `M${r1(x - 4)} ${r1(y - 4)}l8 8m0 -8l-8 8`; }
  return d && svg('path', { d, stroke: T.ink, 'stroke-width': 2, fill: 'none' });
};
function bends(pl, pn, paint, off, keep, bold) {
  const { lines, cross } = strands(pl, pn, off, keep);
  return [lines.map((l, i) => { const c = paint.color(pl.look, pl.ports[i]); return [l.far && svg('path', { d: l.far, stroke: c, opacity: .32 }), l.d && svg('path', { d: l.d, stroke: c, opacity: bold ? 1 : .82, 'stroke-width': bold ? 2.4 : 1.6 }), l.rest && svg('path', { d: l.rest, stroke: c, 'stroke-dasharray': '1 7', opacity: .6 }), l.heads && svg('path', { d: l.heads, fill: c, stroke: 'none' })]; }), crosses(pl.T, cross)];
}

function gate(pl, pn, i, paint, x) {
  const { T, F, look } = pl, p = pl.ports[i], b = pn.gates[i], c = paint.color(look, p), dead = p.st !== 'open', fg = dead ? T.ink : inkOn(c, T.deep), w = pl.gateW, mid = b.y + b.h / 2, two = b.h >= 36, num = numeral(p), fs = two ? 34 : Math.min(25, b.h * .92), face = look === 'threads' ? { 'font-family': `Handjet, ${F}`, 'font-weight': 700, css: { 'font-variation-settings': '"ELGR" 1, "ELSH" 13' } } : { 'font-weight': 800 }, r = Math.min(look === 'orbit' ? 10 : 4, b.h / 2);
  const k = look === 'threads' ? 1 : .74, nw = num ? measure(num, `${look === 'threads' ? 700 : 800} ${fs * k}px ${pl.digit}`) : 0, came = dead && !two ? verdict(p.st) : plural(p.srcs, 'address', 'addresses'), what = dead && num ? verdict(p.st) : word(p);
  const put = (tx, ty, anchor, weight, px, text) => text && svg('text', { x: r1(tx), y: r1(ty), 'text-anchor': anchor, 'font-size': px, 'font-weight': weight, fill: fg }, text);
  return svg('g', { class: 'mark', tabindex: 0, role: 'button', 'aria-label': `Port ${portLabel(p)}` },
    svg('rect', dead ? { x: r1(x + .75), y: r1(b.y + .75), width: r1(w - 1.5), height: r1(b.h - 1.5), rx: r, fill: T.ground, stroke: c, 'stroke-width': 1.5, 'stroke-dasharray': '5 4' } : { x: r1(x), y: r1(b.y), width: r1(w), height: r1(b.h), rx: r, fill: c }),
    num ? [svg('text', { ...face, x: r1(x + 11), y: r1(mid + fs * k * .32), 'font-size': r1(fs * k), fill: fg }, num), put(x + 15 + nw, mid + fs * k * .32, 'start', 500, 12.5, '/' + p.proto),
      two ? [put(x + w - 11, mid - 2.5, 'end', 700, 14, cut(what, `700 14px ${F}`, w - nw - 60)), put(x + w - 11, mid + 13.5, 'end', 400, 13, came)] : b.h > 14 && put(x + w - 11, mid + 4.5, 'end', 700, 13, cut(what, `700 13px ${F}`, w - nw - 60))]
      : [put(x + 12, mid + (two ? -2.5 : 5), 'start', 700, 14, cut(what, `700 14px ${F}`, w - 22)), two && put(x + 12, mid + 13.5, 'start', 400, 13, came)]);
}

function plate(pl, pn, x) { // the host all this is about
  const { T, F, out, part } = pl, b = pn.plate, w = pl.plateW, n = part.host, solid = !out, [c1, c2] = solid ? onInk(T) : [T.ink, T.ink2], r = pl.look === 'orbit' ? 12 : 4;
  let head = [title(n)], fs = 25;
  if (measure(head[0], `700 15px ${F}`) > w - 32 && head[0].split(':').length > 5) { const g = head[0].split(':'), k = Math.ceil(g.length / 2); head = [g.slice(0, k).join(':') + ':', g.slice(k).join(':')]; } // a long IPv6 address takes two lines
  while (fs > 12 && head.some(t => measure(t, `700 ${fs}px ${F}`) > w - 32)) fs -= .5;
  const small = [second(n), n.here && 'captured here'].filter(Boolean), facts = [plural(part.total, 'address', 'addresses'), plural(n.conns, 'connection'), size(n.bytes)], tall = () => fs * (1.2 * head.length - .2) + (small.length + facts.length) * 20 + 12;
  while (tall() + 2 > b.h - 14 && (facts.length > 1 || small.length)) if (facts.length > 1) facts.pop(); else small.pop();
  let y = b.y + b.h / 2 - tall() / 2 + fs * .8;
  const kids = head.map((t, i) => svg('text', { x: r1(x + 17), y: r1(y + i * fs * 1.2), 'font-size': fs, 'font-weight': 700, fill: c1 }, cut(t, `700 ${fs}px ${F}`, w - 28))), line = (t, weight, c) => { y += 20; kids.push(svg('text', { x: r1(x + 17), y: r1(y + 1), 'font-size': 13.5, 'font-weight': weight, fill: c }, cut(t, `${weight} 13.5px ${F}`, w - 28))); };
  y += (head.length - 1) * fs * 1.2;
  small.forEach(t => line(t, 400, c2)); y += 12; facts.forEach(t => line(t, 600, c1));
  return svg('g', { class: 'mark', tabindex: 0, role: 'button', 'aria-label': `${solid ? 'Destination' : 'Source'} ${title(n)}` },
    svg('rect', { x: r1(x + (solid ? 0 : 1)), y: r1(b.y + (solid ? 0 : 1)), width: r1(w - (solid ? 0 : 2)), height: r1(b.h - (solid ? 0 : 2)), rx: r, fill: solid ? T.ink : T.ground, stroke: solid ? 'none' : T.ink, 'stroke-width': 2.4 }), kids);
}

// how full a tag is: from a hundred bytes to ten gigabytes
const fill = b => b ? clamp((Math.log10(Math.max(b, 100)) - 2) / 8, .05, 1) : 0;

// the tags of one host with their threads; the strings and the tags are few
// long paths, so that thousands of addresses stay quick
function wall(pl, paint) {
  const { T, F, out, part, z, look, round, boxX, boxW, wallW } = pl, h = z.tag, strings = new Map(), bars = new Map(), add = (m, k, d) => m.set(k, (m.get(k) || '') + d), texts = [], boxes = [];
  let whole = '', broken = '', heads = '';
  for (const row of pl.rows) {
    const end = tagX(pl, row, row.ips.length - 1);
    row.uses.forEach((u, j) => {
      const y = r1(row.y + lane(pl, row, j));
      add(strings, u.p + (u.ok ? '' : '!'), out ? `M0 ${y}H${r1(boxX - (u.ok ? 7 : 0))}M${r1(boxX + boxW)} ${y}H${r1(end)}` : `M${r1(boxX + boxW)} ${y}H${r1(wallW)}`);
      if (out && u.ok) heads += `M${r1(boxX - 8)} ${r1(row.y + lane(pl, row, j) - 3.2)}l8 3.2l-8 3.2Z`;
    });
    row.ips.forEach((x, i) => {
      const tx = tagX(pl, row, i), ty = row.y - h / 2, all = x.uses.reduce((a, u) => a + u.u + u.d, 0), d = box(tx, ty, row.w, h, round);
      if (x.uses.some(isOpen)) whole += d; else broken += d;
      let bx = tx + 1.5; const len = fill(all) * (row.w - 3);
      for (const u of x.uses) { const w = len * (u.u + u.d) / Math.max(all, 1); if (w > .3) add(bars, u.p, `M${r1(bx)} ${r1(ty + h - 4)}h${r1(w)}v2.5h${r1(-w)}Z`); bx += w; }
      const dim = row.common, shown = row.short ? cut(x.a, `600 ${z.fs}px ${F}`, row.w - 2 * PAD) : x.a; // an address is cut only where the window is too narrow for it
      texts.push(svg('text', { x: r1(tx + PAD), y: r1(row.y + z.fs * .33) }, dim && shown.startsWith(dim) ? [svg('tspan', { fill: out ? onInk(T)[1] : T.ink2, 'font-weight': 400 }, dim), shown.slice(dim.length)] : shown));
    });
  }
  for (const g of pl.groups) {
    const n = g.node, solid = out, [c1, c2] = solid ? onInk(T) : [T.ink, T.ink2], r = look === 'orbit' ? 10 : 4, name = n ? title(n) : g.name, more = n ? second(n) : g.more;
    const label = svg('g', {}, svg('text', { x: r1(boxX + 12), y: more ? 17 : 24, 'font-size': 14.5, 'font-weight': 700, fill: c1 }, cut(name, `700 14.5px ${F}`, boxW - 20)), more && svg('text', { x: r1(boxX + 12), y: 33, 'font-size': 13, fill: c2 }, cut(more, `400 13px ${F}`, boxW - 20)));
    boxes.push(svg('g', { class: 'net' }, n && [6, 3].map((o, i) => svg('rect', { x: r1(boxX + o * 1.6), y: r1(g.y + o), width: r1(boxW - o * 3.2), height: r1(g.h), rx: r, fill: solid ? T.ink : T.ground, 'fill-opacity': solid ? [.3, .6][i] : 1, stroke: solid ? 'none' : T.tag, 'stroke-width': 1.3, 'stroke-opacity': [.5, .8][i] })),
      svg('rect', { x: r1(boxX + .75), y: r1(g.y + .75), width: r1(boxW - 1.5), height: r1(g.h - 1.5), rx: r, fill: solid ? T.ink : T.ground, stroke: solid ? 'none' : T.tag, 'stroke-width': 1.5 }), label));
    g.label = label;
  }
  const color = k => paint.color(look, pl.ports[parseInt(k, 10)]), low = svg('g', { fill: 'none', 'stroke-width': 1.6 }, [...strings].map(([k, d]) => svg('path', { d, stroke: color(k), opacity: k.endsWith('!') ? .45 : .7, 'stroke-dasharray': out && k.endsWith('!') ? '1 6' : null })), heads && svg('path', { d: heads, fill: T.ink, stroke: 'none' }));
  const lit = svg('g', { fill: 'none', 'stroke-width': 2.6 }), veil = svg('path', { fill: T.ground, 'fill-opacity': .66 }), ring = svg('path', { fill: 'none', stroke: T.ink, 'stroke-width': 2 });
  const face = solid => ({ fill: solid ? T.ink : T.ground, stroke: solid ? 'none' : T.tag, 'stroke-width': 1 });
  const root = svg('g', {}, low, lit, svg('g', {}, boxes),
    svg('g', { 'pointer-events': 'none' }, svg('path', { d: whole, ...face(out) }), broken && svg('path', { d: broken, fill: T.ground, stroke: T.tag, 'stroke-width': 1, 'stroke-dasharray': '3 2.5' }), [...bars].map(([k, d]) => svg('path', { d, fill: color(String(k)) })),
      svg('g', { 'font-size': z.fs, 'font-weight': 600, fill: out ? onInk(T)[0] : T.ink }, texts), veil, ring));
  return { root, low, lit, veil, ring, count: part.ips.length };
}

// the label of a tall box stays in sight
function hang(pl, seen) { for (const g of pl.groups) g.label.setAttribute('transform', `translate(0 ${r1(g.y + (g.h <= 60 ? (g.h - 42) / 2 : clamp(seen - g.y + 6, 6, g.h - 48)))})`); }

function headline(pl, W) {
  const { T, F, out } = pl, plateX = out ? M : W - M - pl.plateW, gateX = out ? M + pl.plateW : plateX - pl.gateW, wallX = out ? pl.sideW + pl.boxX : pl.boxX;
  const cap = (x, anchor, a, b) => [svg('text', { x: r1(x), y: 26, 'text-anchor': anchor, 'font-size': 23, 'font-weight': 700, fill: T.ink }, a), svg('text', { x: r1(x), y: 46, 'text-anchor': anchor, 'font-size': 14, fill: T.ink2 }, b)];
  const src = out ? plateX : wallX, dst = out ? wallX : plateX;
  return svg('g', { 'font-family': F, 'pointer-events': 'none' },
    svg('rect', { x: r1(src + 1.25), y: 13, width: 20, height: 20, rx: 4, fill: 'none', stroke: T.tag, 'stroke-width': 2.5 }), svg('path', { d: `M${r1(src + 21)} 23H${r1(src + 34)}`, stroke: T.ink, 'stroke-width': 2.5 }), cap(src + 46, 'start', 'Source', 'opens the connection'),
    cap(gateX + pl.gateW / 2, 'middle', 'Port', 'and protocol'),
    svg('path', { d: `M${r1(dst)} 23h8`, stroke: T.ink, 'stroke-width': 2.5 }), svg('path', { d: `M${r1(dst + 6)} 17l7 6l-7 6Z`, fill: T.ink }), svg('rect', { x: r1(dst + 14), y: 13, width: 20, height: 20, rx: 4, fill: T.ink }), cap(dst + 46, 'start', 'Destination', 'accepts it'));
}

function key(pl, W, text) { // what the tags mean
  const { T, F, look, out } = pl, c = T.cats.web[0], g = svg('g', { 'font-family': F, 'font-size': 13.5, fill: T.ink2, 'pointer-events': 'none' }), r = ROUND[look];
  let x = M;
  const say = t => { g.append(svg('text', { x: r1(x), y: 5 }, t)); x += measure(t, `400 13.5px ${F}`) + 24; };
  for (const [b, t] of [[1e4, '10 KB'], [1e6, '1 MB'], [1e9, '1 GB']]) {
    g.append(svg('path', { d: box(x, -9, 62, 18, r), fill: out ? T.ink : T.ground, stroke: out ? 'none' : T.tag }), svg('path', { d: `M${r1(x + 1.5)} 5h${r1(fill(b) * 59)}v2.5h${r1(-fill(b) * 59)}Z`, fill: c }));
    x += 70; say(t);
  }
  if (pl.rows.some(row => row.uses.some(u => !u.ok))) { g.append(svg('path', { d: `M${x} -4.5l9 9m0 -9l-9 9`, stroke: T.ink, 'stroke-width': 2.2, fill: 'none' })); x += 17; say('refused or no reply'); }
  if (text) g.append(svg('text', { x: W - M, y: 5, 'text-anchor': 'end', 'font-weight': 600, fill: T.ink }, text));
  return g;
}

// ---- the view

// how many ports a window of this height can show beside the tags
export const portsFor = H => clamp(Math.floor((H - HEAD - FOOT - 10) / 36), 4, 14);

export class Every {
  // pick: {ip, net, port, host, list}
  constructor(pick) {
    this.pick = pick;
    this.tip = el('div', { class: 'tip', role: 'tooltip', hidden: true });
    this.head = el('div', { class: 'every-head' });
    this.scroll = el('div', { class: 'every-scroll', tabindex: 0 });
    this.foot = el('div', { class: 'every-foot' });
    this.box = el('div', { class: 'every' }, this.head, this.scroll, this.foot, this.tip);
    this.parts = [];
    this.tops = new Map(); // where each question was left
    let wait = 0;
    this.scroll.addEventListener('scroll', () => { this.tops.set(this.key, this.scroll.scrollTop); if (!this.held) this.leave(); wait ||= requestAnimationFrame(() => { wait = 0; this.follow(); }); }, { passive: true });
    this.scroll.addEventListener('keydown', e => this.keys(e));
    this.scroll.addEventListener('blur', () => this.leave());
    this.box.addEventListener('pointerleave', () => this.leave());
  }

  // the fonts have to be there already, or the words would not fit
  show(data, look, paint, q, key_) {
    Object.assign(this, { data, look, paint, key: key_, held: null });
    this.box.dataset.q = q;
    this.draw();
    if (!calm()) this.scroll.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 300, easing: 'ease-out' });
  }

  draw() {
    const { data, look, paint } = this, out = data.dir === 'out', W = this.scroll.clientWidth, H = Math.max(200, this.scroll.clientHeight), F = LOOKS[look].font;
    this.tip.hidden = true;
    this.parts = data.parts.map((part, i) => {
      const pl = plan(part, out, W, H, look, data.parts.length === 1), w = wall(pl, paint), sideH = Math.min(pl.height, H), pn = panel(pl, sideH), plateX = out ? M : pl.sideW - M - pl.plateW, gateX = out ? M + pl.plateW : plateX - pl.gateW;
      const low = svg('g', { fill: 'none' }), lit = svg('g', { fill: 'none' }), gates = pl.ports.map((_, k) => gate(pl, pn, k, paint, gateX)), host = plate(pl, pn, plateX);
      const rows = svg('svg', { class: 'wall', width: r1(pl.wallW), height: r1(pl.height), viewBox: `0 0 ${r1(pl.wallW)} ${r1(pl.height)}`, 'font-family': F, role: 'img', 'aria-label': `${plural(part.ips.length, 'address', 'addresses')} ${out ? 'that' : 'connect to'} ${title(part.host)}${out ? ' connects to' : ''}. The list has the same as a table.` }, w.root);
      const side = svg('svg', { class: 'every-side', width: r1(pl.sideW), height: r1(sideH), viewBox: `0 0 ${r1(pl.sideW)} ${r1(sideH)}`, 'font-family': F, role: 'group', 'aria-label': `Ports of ${title(part.host)}` }, low, lit, host, gates);
      const less = part.ips.length < part.total, note = less && el('p', { class: 'every-note' }, `${int(part.ips.length)} of ${int(part.total)} addresses, the busiest ones. `, el('button', { type: 'button', class: 'link-btn', onclick: () => data.parts.length > 1 ? this.pick.host(part.host, out) : this.pick.list() }, data.parts.length > 1 ? 'Show this host alone' : 'The list has all'));
      const x = { i, pl, pn, wall: w, low, lit, gates, host, test: null, node: el('div', { class: 'every-part' + (out ? ' is-out' : '') }, out ? [side, rows] : [rows, side]), rows };
      x.whole = el('section', {}, x.node, note);
      gates.forEach((g, k) => this.wire(g, () => this.light(x, y => y.uses.some(u => u.p === k), k), () => this.tellPort(pl.ports[k]), () => this.pick.port(pl.ports[k], part.host, data.parts.length > 1)));
      this.wire(host, () => this.light(x, null), () => [el('strong', {}, title(part.host)), second(part.host) && el('div', {}, second(part.host))], () => this.pick.host(part.host, out));
      rows.addEventListener('pointermove', e => this.over(x, e));
      rows.addEventListener('pointerleave', () => this.leave());
      rows.addEventListener('click', e => this.open(this.hit(x, e)));
      return x;
    });
    const first = this.parts[0].pl, more = data.more && el('p', { class: 'every-note' }, `${plural(data.more, 'more destination')} ${data.more === 1 ? 'is' : 'are'} in the list. `, el('button', { type: 'button', class: 'link-btn', onclick: () => this.pick.list() }, 'Open the list'));
    this.scroll.replaceChildren(...this.parts.map(x => x.whole), ...(more ? [more] : []));
    this.head.replaceChildren(svg('svg', { width: W, height: HEAD - 8, viewBox: `0 0 ${W} ${HEAD - 8}` }, headline(first, W)));
    this.foot.replaceChildren(svg('svg', { width: W, height: FOOT, viewBox: `0 -19 ${W} ${FOOT}` }, key(first, W, this.count())));
    this.scroll.scrollTop = this.tops.get(this.key) || 0;
    let top = 0; // where every part begins, so that scrolling needs no measuring
    for (const x of this.parts) { x.top = top; top += x.whole.offsetHeight; }
    this.follow();
  }

  count() { // different addresses: one that meets several hosts counts once
    const all = new Set(), d = this.data;
    let missing = false;
    for (const p of d.parts) { missing ||= p.ips.length < p.total; for (const x of p.ips) all.add(x.a); }
    return `${missing || d.more ? 'Drawn: ' : ''}${plural(all.size, 'address', 'addresses')}`;
  }

  // the ports stay where they are and the threads follow the rows
  follow() {
    const top = this.scroll.scrollTop, H = this.scroll.clientHeight;
    for (const x of this.parts) {
      const { pl, pn } = x;
      if (x.top > top + H + 50 || x.top + pl.height < top - 50) { x.seen = false; continue; }
      const moved = clamp(top - x.top, 0, pl.height - pn.h);
      if (x.seen && x.moved === moved) continue;
      x.seen = true; x.moved = moved;
      x.low.replaceChildren(...bends(pl, pn, this.paint, -moved).flat(3).filter(Boolean));
      hang(pl, moved);
      if (x.test) this.relight(x);
    }
    if (this.held !== null && this.held !== undefined) this.moment(this.held);
  }

  // ---- lighting some addresses up

  // test says which addresses; port limits it to the threads of one gate
  light(x, test, port) {
    for (const o of this.parts) if (o !== x && o.test) { o.test = null; this.relight(o); }
    if (!x) return;
    x.test = test; x.port = port;
    this.relight(x);
  }
  relight(x) {
    const { pl, pn, wall: w, test, port } = x, on = !!test, h = pl.z.tag;
    w.low.classList.toggle('dim', on); x.low.classList.toggle('dim', on);
    if (!on) { w.lit.replaceChildren(); x.lit.replaceChildren(); w.veil.removeAttribute('d'); w.ring.removeAttribute('d'); x.gates.forEach(g => g.classList.remove('pale')); return; }
    const a = x.moved - 60, b = x.moved + pn.h + 60, rows = new Map(), used = new Set(), lines = new Map();
    let veil = '', ring = '', few = 0;
    for (const row of pl.rows) {
      if (row.y < a || row.y > b) continue;
      let first = -1, last = -1;
      row.ips.forEach((ip, i) => { const yes = test(ip, row), tx = tagX(pl, row, i); if (yes) { if (first < 0) first = i; last = i; few++; ring += box(tx, row.y - h / 2, row.w, h, pl.round); } else veil += `M${r1(tx - 1)} ${r1(row.y - h / 2 - 1)}h${r1(row.w + 2)}v${h + 2}h${r1(-row.w - 2)}Z`; });
      if (first < 0) continue;
      rows.set(row, true);
      row.uses.forEach((u, j) => {
        if (port !== undefined && u.p !== port) return;
        used.add(u.p);
        const y = r1(row.y + lane(pl, row, j)), d = pl.out ? `M0 ${y}H${r1(pl.boxX)}M${r1(pl.boxX + pl.boxW)} ${y}H${r1(tagX(pl, row, last))}` : `M${r1(tagX(pl, row, first) + row.w)} ${y}H${r1(pl.wallW)}`;
        lines.set(u.p, (lines.get(u.p) || '') + d);
      });
    }
    w.veil.setAttribute('d', veil); w.ring.setAttribute('d', few <= 400 ? ring : '');
    w.lit.replaceChildren(...[...lines].map(([p, d]) => svg('path', { d, stroke: this.paint.color(this.look, pl.ports[p]) })));
    x.lit.replaceChildren(...bends(pl, pn, this.paint, -x.moved, (row, u) => rows.has(row) && (port === undefined || u.p === port), true).flat(3).filter(Boolean));
    x.gates.forEach((g, i) => g.classList.toggle('pale', !used.has(i)));
  }

  // replay: who was busy at this moment (0..1 of the capture)
  moment(t) {
    this.held = t;
    if (t === null) { for (const x of this.parts) { x.test = null; this.relight(x); } return; }
    for (const x of this.parts) if (x.seen) { x.test = ip => (ip.act[Math.min(119, Math.floor(t * 120))] || '0') !== '0'; x.port = undefined; this.relight(x); }
  }

  // ---- pointing and choosing

  hit(x, e) {
    const r = x.rows.getBoundingClientRect(), px = e.clientX - r.left, py = e.clientY - r.top, { pl } = x, g = pl.groups.find(g => py >= g.y - 3 && py <= g.y + g.h + 6);
    if (!g) return null;
    if (px >= pl.boxX && px <= pl.boxX + pl.boxW) return { x, g };
    const i = Math.round((py - pl.rows[g.from].y) / pl.z.row) + g.from, row = pl.rows[i], k = row ? Math.floor((px - pl.x0) / row.step) : -1;
    return row && i >= g.from && i < g.to && Math.abs(py - row.y) <= pl.z.tag / 2 + 2 && k >= 0 && k < row.ips.length && px - tagX(pl, row, k) <= row.w ? { x, g, row, k, ip: row.ips[k] } : null;
  }
  over(x, e) {
    const h = this.hit(x, e);
    x.rows.classList.toggle('can', !!h && (!!h.ip || !!h.g.node));
    if (!h) { this.leave(); return; }
    this.aim(h, e.clientX, e.clientY);
  }
  aim(h, px, py) {
    const what = h.ip || h.g;
    if (this.at !== what) {
      this.at = what;
      if (!this.held) this.light(h.x, h.ip ? y => y === h.ip : (_, row) => row.g === h.g);
      this.tip.replaceChildren(...(h.ip ? this.tellIp(h.x, h.ip) : this.tellNet(h.x, h.g)).flat().filter(Boolean));
    }
    this.tip.hidden = false;
    seat(this.tip, this.box, px, py);
  }
  leave() { this.at = null; this.tip.hidden = true; this.cur = null; if (!this.held) this.light(null); }
  open(h) {
    if (!h) return;
    this.leave();
    if (h.ip) this.pick.ip(h.ip, h.x.pl.part.host, this.data.dir === 'out'); else if (h.g.node) this.pick.net(h.g.node, h.x.pl.part.host, this.data.dir === 'out');
  }
  wire(g, light, tell, act) {
    const over = e => { this.at = g; if (!this.held) light(); this.tip.replaceChildren(...tell().flat().filter(Boolean)); this.tip.hidden = false; const r = g.getBoundingClientRect(); seat(this.tip, this.box, e ? e.clientX : r.left, e ? e.clientY : r.bottom); };
    g.addEventListener('pointermove', over);
    g.addEventListener('pointerleave', () => this.leave());
    g.addEventListener('focus', () => { if (g.matches(':focus-visible')) over(null); });
    g.addEventListener('blur', () => this.leave());
    g.addEventListener('click', () => { this.leave(); act(); });
    g.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.stopPropagation(); this.leave(); act(); } });
  }
  keys(e) { // arrows walk from tag to tag
    if (e.target !== this.scroll) return;
    const step = { ArrowLeft: [0, -1], ArrowRight: [0, 1], ArrowUp: [-1, 0], ArrowDown: [1, 0] }[e.key];
    if (e.key === 'Enter' && this.cur) { e.preventDefault(); this.open(this.cur); return; }
    if (!step || !this.parts.length) return;
    e.preventDefault();
    let c = this.cur || { x: this.parts[0], r: 0, k: 0 }, { x, r, k } = c;
    if (this.cur) { k += step[1]; r += step[0]; }
    if (k < 0) { r--; k = 1e9; } else if (step[1] && k >= x.pl.rows[r].ips.length) { r++; k = 0; }
    if (r < 0) { x = this.parts[x.i - 1]; if (!x) return; r = x.pl.rows.length - 1; } else if (r >= x.pl.rows.length) { x = this.parts[x.i + 1]; if (!x) return; r = 0; }
    const row = x.pl.rows[r], y = x.top + row.y, H = this.scroll.clientHeight;
    k = Math.min(k, row.ips.length - 1);
    if (y < this.scroll.scrollTop + 30 || y > this.scroll.scrollTop + H - 30) { this.scroll.scrollTop = y - H / 2; this.follow(); }
    c = { x, r, k, g: row.g, row, ip: row.ips[k] };
    const b = x.rows.getBoundingClientRect();
    requestAnimationFrame(() => requestAnimationFrame(() => { this.aim(c, b.left + tagX(x.pl, row, k) + row.w - 14, x.rows.getBoundingClientRect().top + row.y); this.cur = c; }));
  }

  tellIp(x, ip) {
    const ports = x.pl.ports, line = u => { const p = ports[u.p], many = p.kind === 'closed' || p.kind === 'more'; return el('div', { class: 'tip-row' }, el('span', {}, many ? portName({ ...p, count: u.n }) : portLabel(p), isOpen(u) || p.kind === 'closed' ? '' : `, ${verdict(u.s)}`), el('b', {}, isOpen(u) ? size(u.u + u.d) : plural(u.c, 'attempt'))); };
    const conns = ip.uses.reduce((a, u) => a + u.c, 0);
    return [el('strong', {}, ip.a), ip.name && el('div', {}, ip.name), ip.here && el('div', {}, 'The capture was taken here.'), ip.uses.slice(0, 9).map(line), ip.uses.length > 9 && el('div', {}, `and ${plural(ip.uses.length - 9, 'more port')}`), el('div', { class: 'tip-row' }, el('span', {}, 'Connections'), el('b', {}, int(conns)))];
  }
  tellNet(x, g) { // how many different addresses used which port
    const n = x.pl.ports.map(() => 0);
    for (const ip of g.ips) for (const u of ip.uses) n[u.p]++;
    return [el('strong', {}, g.node ? title(g.node) : g.name), g.node ? el('div', {}, second(g.node)) : g.more && el('div', {}, g.more), n.map((k, i) => k && el('div', { class: 'tip-row' }, el('span', {}, portLabel(x.pl.ports[i])), el('b', {}, plural(k, 'address', 'addresses')))).filter(Boolean).slice(0, 14)];
  }
  tellPort(p) { return [el('strong', {}, portLabel(p)), p.ver && el('div', {}, p.ver), ...[['Addresses', int(p.srcs)], ['Connections', int(p.conns)], ['Traffic', size(p.bytes)]].map(([k, v]) => el('div', { class: 'tip-row' }, el('span', {}, k), el('b', {}, v)))]; }

  close() { this.leave(); }

  // ---- as a file: everything at full length

  sheet() {
    const { data, look, paint } = this, out = data.dir === 'out', T = LOOKS[look], kids = [], single = data.parts.length === 1;
    const long = w => data.parts.reduce((a, part) => a + plan(part, out, w, 700, look, single).height + 22, 0), W = [1440, 1920, 2560, 3600].find(w => long(w) < 7000) || 5000; // thousands of addresses go beside each other rather than on an endless strip
    let y = HEAD + 6, first = null;
    for (const part of data.parts) {
      const pl = plan(part, out, W, 700, look, single), h = pl.height, pn = panel(pl, h), w = wall(pl, paint), plateX = out ? M : pl.sideW - M - pl.plateW, gateX = out ? M + pl.plateW : plateX - pl.gateW, tall = h > 900 ? shrink(pl, pn, 760) : pn;
      hang(pl, 0); first ||= pl;
      kids.push(svg('g', { transform: `translate(${out ? r1(pl.sideW) : 0} ${r1(y)})` }, w.root), svg('g', { transform: `translate(${out ? 0 : r1(pl.wallW)} ${r1(y)})`, fill: 'none' }, bends(pl, tall, paint, 0), svg('g', {}, plate(pl, tall, plateX), pl.ports.map((_, k) => gate(pl, tall, k, paint, gateX)))));
      y += h + 22;
    }
    kids.push(svg('g', { transform: `translate(0 ${r1(y + 14)})` }, key(first, W, this.count())));
    const H = Math.ceil(y + 40);
    return svg('svg', { xmlns: 'http://www.w3.org/2000/svg', width: W, height: H, viewBox: `0 0 ${W} ${H}`, 'font-family': T.font }, headline(first, W), kids);
  }
  svgText() { return svgText(this.sheet(), this.look); }
  png(scale) { return png(this.sheet(), this.look, scale); }
}

// on a long sheet the ports stand together in the middle
function shrink(pl, pn, h) {
  const p = panel(pl, h), up = (pn.h - h) / 2;
  return { h: pn.h, gates: p.gates.map(g => ({ y: g.y + up, h: g.h })), plate: { y: p.plate.y + up, h: p.plate.h } };
}
