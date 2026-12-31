// Traffic over the capture: drag to look at a part of it, or play it.

import { el, svg, clock, icon, clamp, calm, r1, day } from './util.js';

const H = 46, TOP = 14;

export class Timeline {
  constructor({ pickRange, moment }) {
    this.on = { pickRange, moment };
    this.play = el('button', { class: 'btn square', type: 'button', 'aria-label': 'Replay the capture', title: 'Replay the capture', onclick: () => this.toggle() }, icon('play'));
    this.now = el('div', { class: 'time-now', 'aria-live': 'off' });
    this.plot = el('div', { class: 'time-plot' });
    this.reset = el('button', { class: 'btn quiet', type: 'button', hidden: true, onclick: () => pickRange(null) }, 'Whole capture');
    this.box = el('div', { class: 'time' }, this.play, this.plot, el('div', { class: 'time-side' }, this.now, this.reset));
    this.plot.addEventListener('pointerdown', e => this.brush(e));
    this.plot.addEventListener('keydown', e => this.keys(e));
  }

  // t: the timeline of the graph; cap: capture; range: {from, to} in slices or null
  show(t, cap, range, findings) {
    this.stop(true);
    this.t = t; this.cap = cap; this.range = range; this.found = findings;
    this.reset.hidden = !range;
    this.draw();
  }

  msAt(slice) { return this.cap.t0 + slice * this.cap.width; }

  draw() {
    if (!this.t) return;
    const { t, cap } = this, W = Math.max(200, this.plot.clientWidth), n = t.steps, p = W / n, top = Math.max(1, ...t.sel);
    // square root keeps small traffic visible beside a large copy
    const y = v => v ? Math.max(2, Math.sqrt(v / top) * (H - 4)) : 0, path = list => { let d = ''; for (let i = 0; i < n; i++) { const h = y(list[i]); if (h) d += `M${r1((i + .5) * p)} ${H}v${r1(-h)}`; } return d; };
    const wide = Math.max(1, Math.min(p * .74, 14)), whole = t.sel.every((v, i) => v === t.all[i]); // a filter shows its own traffic, on its own scale
    const kids = [svg('rect', { x: 0, y: 0, width: W, height: H, fill: 'var(--band)' })];
    if (this.range) { const a = this.range.from / cap.slices * W, b = this.range.to / cap.slices * W; kids.push(svg('rect', { x: r1(a), y: 0, width: r1(b - a), height: H, fill: 'var(--hover)' })); }
    kids.push(svg('path', { d: path(t.sel), stroke: whole && !this.range ? 'var(--bars)' : 'var(--barson)', 'stroke-width': r1(wide) }));
    if (this.range) for (const s of [this.range.from, this.range.to]) kids.push(svg('path', { d: `M${r1(clamp(s / cap.slices * W, 1.5, W - 1.5))} -3V${H + 3}`, stroke: 'var(--ink)', 'stroke-width': 3, 'stroke-linecap': 'round' }));
    this.cursor = svg('path', { d: `M0 -4V${H + 4}`, stroke: 'var(--ink)', 'stroke-width': 2, visibility: 'hidden' });
    kids.push(this.cursor);
    const ticks = [], span = cap.width * cap.slices, count = Math.max(2, Math.floor(W / 130)), steps = [.1, .2, .5, 1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800].map(s => s * 1000);
    const step = steps.find(s => span / s <= count) || span / count, off = new Date(cap.t0).getTimezoneOffset() * 60000;
    for (let at = Math.ceil((cap.t0 - off) / step) * step + off; at <= cap.t0 + span; at += step) {
      const x = (at - cap.t0) / span * W;
      if (x < 26 || x > W - 26) continue;
      const text = step >= 86400000 ? day(at).slice(5) : step < 1000 ? clock(at, true).slice(0, 10) : step % 60000 ? clock(at) : clock(at).slice(0, 5);
      ticks.push(svg('text', { x: r1(x), y: H + 17, 'text-anchor': 'middle', 'font-size': 12.5, fill: 'var(--ink2)' }, text));
    }
    for (const f of this.found || []) { // where the warnings are
      if (!f.marks?.length || f.level === 'notice') continue;
      const x = clamp(f.marks[0] / cap.slices * W, 5, W - 5);
      kids.push(svg('g', { class: 'time-mark' }, svg('title', {}, f.title), svg('path', { d: `M${r1(x)} ${-TOP + 2}l5 5l-5 5l-5 -5Z`, fill: f.level === 'alert' ? 'var(--bad)' : 'var(--ink)' })));
    }
    const label = this.range ? `Part of the capture, ${clock(this.msAt(this.range.from))} to ${clock(this.msAt(this.range.to))}` : `Traffic from ${clock(cap.first)} to ${clock(cap.last)}`;
    this.plot.replaceChildren(svg('svg', { width: W, height: TOP + H + 22, viewBox: `0 ${-TOP} ${W} ${TOP + H + 22}`, role: 'img', 'aria-label': label, 'font-family': 'inherit' }, kids, ticks));
    this.say(this.range ? `${clock(this.msAt(this.range.from))} to ${clock(this.msAt(this.range.to))}` : `${clock(cap.first)} to ${clock(cap.last)}`);
  }

  say(text) { this.now.textContent = text; }

  brush(e) {
    if (e.button || !this.t) return;
    this.stop();
    const box = this.plot.getBoundingClientRect(), at = x => clamp((x - box.left) / box.width, 0, 1), a = at(e.clientX), n = this.cap.slices;
    const shade = el('div', { class: 'time-brush' });
    this.plot.append(shade);
    this.plot.setPointerCapture(e.pointerId);
    const move = ev => {
      const b = at(ev.clientX), lo = Math.min(a, b), hi = Math.max(a, b);
      shade.style.left = lo * 100 + '%'; shade.style.width = (hi - lo) * 100 + '%';
      this.say(`${clock(this.msAt(lo * n))} to ${clock(this.msAt(hi * n))}`);
    };
    const up = ev => {
      this.plot.removeEventListener('pointermove', move);
      this.plot.removeEventListener('pointerup', up);
      this.plot.removeEventListener('pointercancel', up);
      shade.remove();
      const b = at(ev.clientX), lo = Math.min(a, b), hi = Math.max(a, b);
      if ((hi - lo) * box.width < 5 || ev.type === 'pointercancel') { this.draw(); return; }
      const from = Math.floor(lo * n), to = Math.max(from + 1, Math.ceil(hi * n));
      this.on.pickRange(from === 0 && to >= n ? null : { from, to });
    };
    this.plot.addEventListener('pointermove', move);
    this.plot.addEventListener('pointerup', up);
    this.plot.addEventListener('pointercancel', up);
  }

  keys(e) {
    const move = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
    if (!move || !this.t) return;
    e.preventDefault();
    const n = this.cap.slices, s = Math.max(1, Math.round(n / 40)), r = this.range || { from: 0, to: n };
    const next = e.shiftKey ? { from: r.from, to: clamp(r.to + move * s, r.from + 1, n) } : { from: clamp(r.from + move * s, 0, n - (r.to - r.from)), to: clamp(r.to + move * s, r.to - r.from, n) };
    this.on.pickRange(next.from === 0 && next.to === n ? null : next);
  }

  toggle() { this.timer ? this.stop() : this.start(); }

  start() {
    if (!this.t) return;
    const n = this.cap.slices, a = (this.range?.from ?? 0) / n, b = (this.range?.to ?? n) / n, run = calm() ? 24000 : 16000;
    let t0 = performance.now(), last = -1;
    this.play.replaceChildren(icon('pause'));
    this.play.setAttribute('aria-label', 'Stop the replay');
    this.cursor.setAttribute('visibility', 'visible');
    const W = this.plot.clientWidth;
    const step = () => {
      const f = Math.min(1, (performance.now() - t0) / run), t = a + (b - a) * f;
      this.cursor.setAttribute('transform', `translate(${r1(t * W)} 0)`);
      this.say(clock(this.msAt(t * n)));
      const k = Math.floor(t * 120);
      if (k !== last) { last = k; this.on.moment(Math.min(t, .9999)); }
      if (f < 1) this.timer = requestAnimationFrame(step); else this.stop();
    };
    this.timer = requestAnimationFrame(step);
  }

  stop(silent) {
    if (!this.timer) return;
    cancelAnimationFrame(this.timer);
    this.timer = 0;
    this.play.replaceChildren(icon('play'));
    this.play.setAttribute('aria-label', 'Replay the capture');
    this.cursor?.setAttribute('visibility', 'hidden');
    this.on.moment(null);
    if (!silent) this.draw();
  }
}
