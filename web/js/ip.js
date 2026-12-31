// Just enough about addresses to find the mark that holds one.

export function parse(text) { // [number, bits] or null
  if (/^\d+\.\d+\.\d+\.\d+$/.test(text)) return [text.split('.').reduce((a, x) => a * 256n + BigInt(x), 0n), 32];
  if (!text.includes(':')) return null;
  const v4 = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(text);
  if (v4) { const n = parse(v4[2])[0]; text = `${v4[1]}${(n >> 16n).toString(16)}:${(n & 65535n).toString(16)}`; }
  const [a, b] = text.split('::'), left = a ? a.split(':') : [], right = b ? b.split(':') : [];
  const all = b === undefined ? left : [...left, ...Array(8 - left.length - right.length).fill('0'), ...right];
  return all.length === 8 ? [all.reduce((s, x) => s * 65536n + BigInt('0x' + (x || '0')), 0n), 128] : null;
}
// how closely a network fits an address: its prefix length, or -1
export function inside(addr, net) {
  const [base, len] = net.split('/'), a = parse(addr.split('/')[0]), b = parse(base);
  if (!a || !b || a[1] !== b[1]) return -1;
  const bits = len === undefined ? a[1] : Number(len), cut = BigInt(a[1] - bits);
  return a[0] >> cut === b[0] >> cut ? bits : -1;
}
const own = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16', '127.0.0.0/8', '0.0.0.0/8', 'fc00::/7', 'fe80::/10', '::1/128', '::/128'];
export const isPublic = addr => own.every(n => inside(addr, n) < 0);

// the position of the mark that holds an address, or -1
export function find(marks, addr) {
  let best = -1, fit = -1;
  marks.forEach((m, i) => {
    let f = -1;
    if (m.id === addr) f = 999;
    else if (m.kind === 'net') f = inside(addr, m.addr);
    else if (m.kind === 'internet') f = isPublic(addr) ? 0 : -1;
    else if (m.kind === 'private') f = isPublic(addr) ? -1 : 0;
    else if (m.kind === 'rest') f = 0;
    if (f > fit) { best = i; fit = f; }
  });
  return best;
}
