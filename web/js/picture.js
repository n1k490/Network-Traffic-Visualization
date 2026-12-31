// The stage: draws the chosen look, and handles pointing, clicking, replay and
// saving the picture.

import { el, calm, seat } from './util.js';
import { LOOKS, ready } from './looks.js';
import { build, linkTip, markTip } from './scene.js';
import { find } from './ip.js';
import { svgText, png } from './print.js';
import * as threads from './threads.js';
import * as orbit from './orbit.js';
import * as towers from './towers.js';

const views = { threads, orbit, towers };
export const roomFor = (look, W, H, focus) => views[look].room(W, H, focus);

export class Picture {
  constructor({ pickMark, pickLink }) {
    this.pick = { mark: pickMark, link: pickLink };
    this.tip = el('div', { class: 'tip', role: 'tooltip', hidden: true });
    this.box = el('div', { class: 'picture' }, this.tip);
    this.root = null;
    this.held = null; // links that stay lit while replaying
    this.box.addEventListener('pointerleave', () => this.hover(null));
  }

  async show(graph, look, W, H, paint, from) {
    await ready(look);
    const sc = build(graph), v = views[look].draw(sc, W, H, paint);
    const old = this.root;
    this.sc = sc; this.v = v; this.look = look;
    this.root = v.root;
    v.root.classList.add('sheet');
    this.of = { src: sc.src.map(() => []), dst: sc.dst.map(() => []), port: sc.ports.map(() => []) };
    for (const l of sc.links) { this.of.src[l.s].push(l.i); this.of.dst[l.d].push(l.i); this.of.port[l.p].push(l.i); }
    v.marks.forEach(m => {
      const go = e => { e.preventDefault(); this.hover(null); this.pick.mark(m.side, m.side === 'port' ? sc.ports[m.i] : sc[m.side][m.i], m, e, m.g.getBoundingClientRect()); };
      m.g.addEventListener('click', go);
      m.g.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') go(e); });
      const set = m.links || this.of[m.side][m.i];
      const over = e => this.hover(new Set(set), () => m.tip ? m.tip() : markTip(sc, m.side, m.i), e, m.g);
      m.g.addEventListener('pointermove', over);
      m.g.addEventListener('focus', () => { if (m.g.matches(':focus-visible')) over(null); });
      m.g.addEventListener('blur', () => this.hover(null));
      m.g.addEventListener('pointerleave', () => this.hover(null));
    });
    v.links.forEach((l, i) => {
      if (!l) return;
      l.g.addEventListener('pointermove', e => this.hover(new Set([i]), () => linkTip(sc, sc.links[i]), e));
      l.g.addEventListener('pointerleave', () => this.hover(null));
      l.g.addEventListener('click', e => { this.hover(null); this.pick.link(sc.links[i], e); });
    });
    this.hover(null);
    if (old) old.remove();
    this.box.prepend(v.root);
    if (!calm()) {
      v.root.animate([{ opacity: 0 }, { opacity: 1 }], { duration: old ? 260 : 420, easing: 'ease-out' });
      if (from && v.hero) this.fly(from, v.marks.find(m => m.side === v.hero.side && m.i === v.hero.i));
    }
  }

  // the clicked host grows into its new place
  fly(from, mark) {
    if (!mark || !from.width) return;
    const box = this.box.getBoundingClientRect(), to = mark.g.getBoundingClientRect(), T = LOOKS[this.look];
    const g = el('div', { class: 'ghost', css: { background: T.ink, left: to.left - box.left + 'px', top: to.top - box.top + 'px', width: to.width + 'px', height: to.height + 'px', 'border-radius': this.look === 'orbit' ? '50%' : '4px' } });
    this.box.append(g);
    const a = `translate(${from.left - to.left}px, ${from.top - to.top}px) scale(${from.width / to.width}, ${from.height / to.height})`;
    g.animate([{ transform: a, opacity: .95 }, { transform: 'none', opacity: .9, offset: .7 }, { transform: 'none', opacity: 0 }], { duration: 430, easing: 'cubic-bezier(.3,.8,.3,1)' }).finished.then(() => g.remove(), () => g.remove());
  }

  // light some links up and let the others step back; null shows all again
  light(set) {
    const { v, sc } = this;
    if (!v) return;
    const on = { src: new Set(), dst: new Set(), port: new Set() };
    if (set) for (const i of set) { const l = sc.links[i]; on.src.add(l.s); on.dst.add(l.d); on.port.add(l.p); }
    v.links.forEach((l, i) => { if (l) { const off = !!set && !set.has(i); l.g.classList.toggle('off', off); l.bead?.classList.toggle('gone', off); } });
    v.marks.forEach(m => { const off = !!set && !(m.links ? m.links.some(i => set.has(i)) : on[m.side].has(m.i)); m.g.classList.toggle('pale', off); m.also?.classList.toggle('pale', off); });
  }

  hover(set, tip, e, mark) {
    if (this.held) set = set ? new Set([...set].filter(i => this.held.has(i))) : this.held;
    const key = set ? [...set].join() : '';
    if (key !== this.lit) { this.lit = key; this.light(set); }
    if (!tip) { this.tip.hidden = true; this.tipFor = null; return; }
    const what = mark || e?.currentTarget;
    if (this.tipFor !== what) { this.tipFor = what; this.tip.replaceChildren(...tip().filter(Boolean)); }
    this.tip.hidden = false;
    const r = mark && !e ? mark.getBoundingClientRect() : null;
    seat(this.tip, this.box, r ? r.right : e.clientX, r ? r.top : e.clientY);
  }

  // light up the line that a row of the list belongs to
  point(row, port) {
    if (!row || !this.sc) { this.hover(null); return; }
    const sc = this.sc, s = find(sc.src, row.src), d = find(sc.dst, row.dst), on = sc.links.filter(l => l.s === s && l.d === d);
    const exact = on.filter(l => sc.ports[l.p].id === port), set = exact.length ? exact : on.filter(l => ['more', 'closed'].includes(sc.ports[l.p].kind));
    this.hover(set.length ? new Set(set.map(l => l.i)) : null);
  }

  // replay: keep only the links that were busy at this moment (0..1 of the capture)
  moment(t) {
    if (t === null) { this.held = null; this.lit = '?'; this.hover(null); return; }
    const on = new Set();
    this.sc.links.forEach((l, i) => { const c = l.act[Math.min(l.act.length - 1, Math.floor(t * l.act.length))]; if (c && c !== '0') on.add(i); });
    this.held = on;
    this.lit = '?';
    this.hover(null);
  }

  svgText() { return svgText(this.v.root, this.look); }
  png(scale) { return png(this.v.root, this.look, scale); }
}
