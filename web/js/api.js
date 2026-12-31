// Talking to the server.

export class ApiError extends Error {
  constructor(status, text) { super(text); this.status = status; }
}

export async function api(path, { method = 'GET', body, signal } = {}) {
  let r;
  try {
    r = await fetch('/api/' + path, { method, signal, headers: body === undefined ? {} : { 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch (e) {
    if (e.name === 'AbortError') throw e;
    throw new ApiError(0, 'The server does not answer. Check that nakadi is still running.');
  }
  let data = null;
  try { data = await r.json(); } catch (e) { if (e.name === 'AbortError') throw e; }
  if (!r.ok) {
    if (r.status === 401) document.dispatchEvent(new CustomEvent('signedout'));
    throw new ApiError(r.status, data?.error || `The server answered with an error (${r.status}).`);
  }
  return data;
}

export const query = o => {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(o)) if (v !== undefined && v !== null && v !== '' && v !== false) p.set(k, v === true ? '1' : v);
  const s = p.toString();
  return s ? '?' + s : '';
};

// upload with progress; fetch cannot report it
export function upload(files, name, progress) {
  const x = new XMLHttpRequest();
  const done = new Promise((ok, no) => {
    x.open('POST', '/api/captures');
    x.upload.onprogress = e => progress(e.loaded, e.total);
    x.onload = () => {
      let d = null;
      try { d = JSON.parse(x.responseText); } catch { /* not ours */ }
      if (x.status === 200) ok(d);
      else no(new ApiError(x.status, d?.error || (x.status === 413 ? 'A web server in front of nakadi refused a file of this size.' : `The upload failed (${x.status}).`)));
    };
    x.onerror = () => no(new ApiError(0, 'The upload was interrupted. The server may have refused the file or gone away.'));
    x.onabort = () => no(new DOMException('stopped', 'AbortError'));
    const f = new FormData();
    if (name) f.append('name', name);
    for (const file of files) f.append('file', file, file.name);
    x.send(f);
  });
  return { done, stop: () => x.abort() };
}

// fetch a file and hand it to the browser as a download
export async function download(path, body) {
  const r = await fetch('/api/' + path, { method: body ? 'POST' : 'GET', body });
  if (!r.ok) {
    let d = null;
    try { d = await r.json(); } catch { /* no words */ }
    if (r.status === 401) document.dispatchEvent(new CustomEvent('signedout'));
    throw new ApiError(r.status, d?.error || `The export failed (${r.status}).`);
  }
  const cd = r.headers.get('Content-Disposition') || '';
  const m = /filename\*=utf-8''([^;]+)/i.exec(cd), n = /filename="?([^";]+)"?/i.exec(cd);
  save(await r.blob(), m ? decodeURIComponent(m[1]) : n ? n[1] : 'nakadi');
}

export function save(blob, name) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 60000);
}
