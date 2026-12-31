// The filter is plain text, the same that the server reads. These helpers
// change single terms of it.

const alias = { from: 'src', source: 'src', to: 'dst', destination: 'dst' };
const split = tok => {
  const neg = tok.length > 1 && (tok[0] === '-' || tok[0] === '!'), t = neg ? tok.slice(1) : tok, i = t.indexOf(':');
  const key = i > 0 ? t.slice(0, i).toLowerCase() : '';
  if (!['src', 'from', 'source', 'dst', 'to', 'destination', 'host', 'ip', 'net', 'port', 'proto', 'app', 'service', 'name', 'result'].includes(key)) return { tok, neg, key: '', val: t };
  return { tok, neg, key: alias[key] || key, val: t.slice(i + 1) };
};

export const terms = q => (q || '').split(/\s+/).filter(Boolean).map(split);
export const get = (q, key) => { const t = terms(q).filter(x => x.key === key && !x.neg); return t.length ? t.map(x => x.val).join(',') : ''; };
export const drop = (q, key) => terms(q).filter(x => x.key !== key || x.neg).map(x => x.tok).join(' ');
export const put = (q, key, val) => { const rest = drop(q, key); return val ? `${rest} ${key}:${val}`.trim() : rest; };
export const without = (q, tok) => terms(q).filter(x => x.tok !== tok).map(x => x.tok).join(' ');

// the same port, also when the protocol was left out: 443 is 443/tcp and 443/udp
export const samePort = (typed, id) => typed === id || !typed.includes('/') && id.startsWith(typed + '/');

const words = { src: 'from', dst: 'to', port: 'port', host: 'host', ip: 'host', net: 'network', proto: 'protocol', app: 'service', service: 'service', name: 'name', result: 'result' };
const results = { open: 'answered', failed: 'without an answer', refused: 'refused', silent: 'without a reply' };
export const say = t => t.key === 'result' && results[t.val] ? `${t.neg ? 'not ' : ''}${results[t.val]}` : `${t.neg ? 'not ' : ''}${t.key ? words[t.key] + ' ' : ''}${t.val.replaceAll(',', ', ')}`;
