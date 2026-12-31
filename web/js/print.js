// A picture as a file: with its fonts inside, so that it looks the same
// anywhere.

import { el, svg } from './util.js';
import { LOOKS } from './looks.js';

const FONTS = { threads: [['Noto Sans', 'noto-sans.woff2'], ['Handjet', 'handjet.woff2']], orbit: [['Sofia Sans', 'sofia-sans.woff2']], towers: [['Overpass', 'overpass.woff2']] };

async function face([name, file]) {
  const b = new Uint8Array(await (await fetch('/fonts/' + file)).arrayBuffer());
  let s = '';
  for (let i = 0; i < b.length; i += 32768) s += String.fromCharCode(...b.subarray(i, i + 32768));
  return `@font-face{font-family:"${name}";src:url(data:font/woff2;base64,${btoa(s)}) format("woff2");font-weight:100 900}`;
}
const extent = root => root.getAttribute('viewBox').split(' ').slice(2).map(Number);

export async function svgText(root, look) {
  const c = root.cloneNode(true), [w, h] = extent(root), st = svg('style');
  c.querySelectorAll('.beads, .hint').forEach(x => x.remove());
  c.querySelectorAll('[tabindex]').forEach(x => { x.removeAttribute('tabindex'); x.removeAttribute('role'); });
  c.querySelectorAll('[class]').forEach(x => x.removeAttribute('class'));
  c.removeAttribute('class');
  st.textContent = (await Promise.all(FONTS[look].map(face))).join('');
  c.prepend(st, svg('rect', { width: w, height: h, fill: LOOKS[look].ground }));
  return new XMLSerializer().serializeToString(c);
}

const SIDE = 16000, AREA = 100e6; // what a canvas can hold in every browser
export async function png(root, look, scale = 2) {
  const text = await svgText(root, look), [w, h] = extent(root), k = Math.min(scale, SIDE / w, SIDE / h, Math.sqrt(AREA / w / h));
  const url = URL.createObjectURL(new Blob([text], { type: 'image/svg+xml' })), img = new Image();
  try {
    img.src = url;
    await img.decode();
    await new Promise(r => setTimeout(r, 60)); // the fonts inside need a moment
    const c = el('canvas', { width: Math.round(w * k), height: Math.round(h * k) });
    c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
    return await new Promise((ok, no) => c.toBlob(b => b ? ok(b) : no(new Error('The picture could not be made.')), 'image/png'));
  } finally { URL.revokeObjectURL(url); }
}
