// The three looks. Each has its own ground, type and colours; the colours say
// what kind of service a port is.

const nightWeb = ['#f5c93d', '#fff0a6', '#c5dc4e', '#ffa62b'];
const night = {
  web: nightWeb, db: ['#f66a1c', '#ff9a76', '#e0463c', '#ffc2a1'], files: ['#4dc588', '#a5e8b8', '#1fa7a0', '#7fd6c9'],
  infra: ['#e6f0fa', '#b9d3ea', '#8fd0df', '#d7d3f2'], mail: ['#cc74bc', '#f0a9dd', '#a467d6', '#ff8fb0'],
  remote: ['#79b8ff', '#4b8df0', '#a9d4ff', '#7a8cf5'], other: ['#92a4ce', '#b7c3e0', '#7f8fbe', '#a5b0c9'],
};
const plum = { ...night, other: ['#b49abc', '#d0bcd6', '#987da1', '#bfa9b0'] };
const dayc = {
  web: ['#f2b600', '#e0cf4a', '#a5b81f', '#f58f00'], db: ['#ea5a1f', '#f08a62', '#c8342b', '#f2a57f'], files: ['#2fae72', '#79cf9c', '#148a86', '#5dbcb0'],
  infra: ['#53658d', '#7f92b8', '#3b7d92', '#7a6fae'], mail: ['#bd5cae', '#d98fcd', '#8c51bf', '#d9608a'],
  remote: ['#3f8aec', '#1f5fc0', '#7fb2f2', '#5a62d8'], other: ['#9fabc0', '#bac4d3', '#8190a8', '#a6a9b0'],
};

export const LOOKS = {
  threads: {
    title: 'Threads', dark: true, font: '"Noto Sans", "Segoe UI", system-ui, sans-serif', load: ['600 15px "Noto Sans"', '700 34px Handjet'],
    ground: '#14255a', bar: '#0c1945', ink: '#f3f7fe', ink2: '#b5c4e4', ink3: '#92a4ce', line: '#3d5494', tag: '#7f93c8', deep: '#0c1945', deep2: '#3b4a78',
    field: '#14255a', btn: '#f3f7fe', btnInk: '#0c1945', band: '#0f1d4d', bars: '#5d72b0', barsOn: '#dbe5fb', panel: '#0f1d4d', hover: '#1c3070', radius: 4, bad: '#ffb3a6', cats: night,
  },
  orbit: {
    title: 'Orbit', dark: true, font: '"Sofia Sans", "Segoe UI", system-ui, sans-serif', load: ['600 15px "Sofia Sans"'],
    ground: '#2a1230', bar: '#1f0b25', ink: '#fbf3fb', ink2: '#d3b9d6', ink3: '#b797bb', line: '#5d3a66', tag: '#d3b9d6', deep: '#2a1230', deep2: '#5b3f63',
    field: '#2a1230', btn: '#fbf3fb', btnInk: '#2a1230', band: '#220d28', bars: '#7d5786', barsOn: '#f1dcf3', panel: '#220d28', hover: '#3a1c42', radius: 22, bad: '#ffb1a8', cats: plum,
  },
  towers: {
    title: 'Towers', dark: false, font: 'Overpass, "Segoe UI", system-ui, sans-serif', load: ['600 15px Overpass'],
    ground: '#d8e2e8', bar: '#f6f9fb', ink: '#14233a', ink2: '#46576f', ink3: '#5d6d80', line: '#b4c2ce', tag: '#14233a', deep: '#14233a', deep2: '#46576f',
    field: '#ffffff', btn: '#14233a', btnInk: '#ffffff', band: '#cbd7df', bars: '#a3b3c1', barsOn: '#3d516a', panel: '#edf2f5', hover: '#dfe8ed', radius: 6, bad: '#a92b12', cats: dayc,
  },
};
export const PICTURES = ['threads', 'orbit', 'towers'];

export function wear(name) {
  const t = LOOKS[name], st = document.documentElement.style;
  for (const k of ['ground', 'bar', 'ink', 'ink2', 'ink3', 'line', 'field', 'btn', 'btnInk', 'band', 'bars', 'barsOn', 'panel', 'hover', 'bad', 'font']) st.setProperty('--' + k.toLowerCase(), t[k]);
  st.setProperty('--radius', t.radius + 'px');
  st.setProperty('--small', Math.min(t.radius, 12) + 'px');
  st.colorScheme = t.dark ? 'dark' : 'light';
  document.documentElement.dataset.look = name;
}

export const ready = name => Promise.all(LOOKS[name].load.map(f => document.fonts.load(f))).catch(() => {});

// Ports of one kind share a family of colours. The first port of a kind that
// shows up takes the main colour and keeps it while the capture is open.
const usual = { '443/tcp': 0, '80/tcp': 1, '8080/tcp': 2, '8443/tcp': 3, '3306/tcp': 0, '5432/tcp': 1, '22/tcp': 0, '3389/tcp': 1, '53/udp': 0, '53/tcp': 1, '25/tcp': 0, '445/tcp': 0 };
export class Paint {
  constructor() { this.at = new Map(); this.used = {}; }
  slot(port) {
    if (port.kind === 'closed' || port.kind === 'more') return 0;
    let n = this.at.get(port.id);
    if (n === undefined) {
      const used = this.used[port.cat] ||= [];
      n = usual[port.id];
      if (n === undefined || used.includes(n)) { n = 0; while (used.includes(n) && n < 40) n++; }
      used.push(n);
      this.at.set(port.id, n);
    }
    return n;
  }
  color(look, port) { const c = LOOKS[look].cats[port.cat] || LOOKS[look].cats.other; return c[this.slot(port) % c.length]; }
}

// what a coloured plate can carry: dark or light text
const lum = hex => { const c = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255).map(v => v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4); return .2126 * c[0] + .7152 * c[1] + .0722 * c[2]; };
export const contrast = (a, b) => { const x = lum(a), y = lum(b); return (Math.max(x, y) + .05) / (Math.min(x, y) + .05); };
export const inkOn = (bg, dark, light = '#ffffff') => contrast(bg, dark) >= contrast(bg, light) ? dark : light;
export const shade = (hex, k) => '#' + [1, 3, 5].map(i => { const v = parseInt(hex.slice(i, i + 2), 16); return Math.round(k < 0 ? v * (1 + k) : v + (255 - v) * k).toString(16).padStart(2, '0'); }).join('');
