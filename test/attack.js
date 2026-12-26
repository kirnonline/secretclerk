'use strict';
// Random attacks on a throwaway vault with made-up secrets. Run: node test/attack.js [seconds] [seed]
// Every part runs in its own process. A finding prints the seed, so it can be repeated.
const crypto = require('node:crypto'); const fs = require('node:fs'); const http = require('node:http'); const net = require('node:net');
const os = require('node:os'); const path = require('node:path'); const { once } = require('node:events'); const { spawn } = require('node:child_process');
const core = require('../src/core'); const { Vault, serve } = require('../src/daemon'); const { createProxy } = require('../src/proxy');

const SECONDS = Number(process.argv[2] || 30); const SEED = Number(process.argv[3] || crypto.randomInt(1e9)); const PART = process.argv[4];
let state = SEED;
const rnd = () => { state = (state + 0x6d2b79f5) | 0; let t = Math.imul(state ^ (state >>> 15), 1 | state); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32; };
const int = (n) => Math.floor(rnd() * n); const pick = (a) => a[int(a.length)]; const times = (n, f) => Array.from({ length: n }, (_, i) => f(i));
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });
const bad = (what, info) => { console.log(`FOUND ${PART} seed ${SEED}: ${what}\n  ${JSON.stringify(info).slice(0, 600)}`); process.exit(1); };
const ALPHABETS = ['abcdefghijklmnopqrstuvwxyz0123456789', 'ABCDEFabcdef0123456789', 'aB3-_.~', 'xY7!"#$%&\'()*+,/:;<=>?@[]^`{|}\\', 'a1 \u010d\u0161\u017e\u00fc\u00df\u00e9', 'k9\u65e5\u672c\ud83d\ude00'].map((s) => [...s]);
const word = (n, a = pick(ALPHABETS)) => times(n, () => pick(a)).join('');

// ---------- blanking ----------
const hexU = (c, n) => c.toString(16).padStart(n, '0');
const ENC = {
  plain: (s) => s, url: encodeURIComponent, urlAll: (s) => [...Buffer.from(s)].map((b) => `%${hexU(b, 2)}`).join(''),
  form: (s) => new URLSearchParams({ a: s }).toString().slice(2),
  json: (s) => JSON.stringify(s).slice(1, -1), ascii: (s) => JSON.stringify(s).slice(1, -1).replace(/[\u0080-\uffff]/g, (c) => `\\u${hexU(c.charCodeAt(0), 4)}`),
  jsonAll: (s) => s.split('').map((c) => `\\u${hexU(c.charCodeAt(0), 4)}`).join(''),
  html: (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', '\'': '&#39;' }[c])),
  htmlAll: (s) => [...s].map((c) => `&#x${c.codePointAt(0).toString(16)};`).join(''),
  b64: (s) => Buffer.from(s).toString('base64'), b64url: (s) => Buffer.from(s).toString('base64url'), hex: (s) => Buffer.from(s).toString('hex'), HEX: (s) => Buffer.from(s).toString('hex').toUpperCase(),
  numbers: (s) => JSON.stringify([...Buffer.from(s)]), rot13: (s) => s.replace(/[a-z]/gi, (c) => String.fromCharCode(c.charCodeAt(0) + (c.toLowerCase() < 'n' ? 13 : -13))), reversed: (s) => [...s].reverse().join(''),
  jsonTwice: (s) => ENC.json(ENC.json(s)), b64json: (s) => ENC.json(ENC.b64(s)), urlb64: (s) => encodeURIComponent(ENC.b64(s)), b64b64: (s) => ENC.b64(ENC.b64(s)), urlTwice: (s) => encodeURIComponent(encodeURIComponent(s)),
};
const wrap = { none: (s) => s, lines76: (s) => s.replace(/.{76}/g, '$&\r\n'), spaced: (s) => [...s].join(' ') };
async function blanking(until) {
  let n = 0;
  while (Date.now() < until) {
    const secret = word(8 + int(50)); if (new Set(secret).size < 4) continue;
    const r = core.makeRedactor([secret]); const enc = pick(Object.keys(ENC)); const w = /^(b64|hex)/i.test(enc) ? pick(Object.keys(wrap)) : 'none';
    // the secret sits inside a longer text that is encoded as a whole
    const inner = /^b64|urlb64/.test(enc) && rnd() < 0.7 ? word(int(9), ALPHABETS[0]) + secret + word(int(9), ALPHABETS[0]) : secret;
    const coded = wrap[w](ENC[enc](inner)); const text = `${word(int(5), ALPHABETS[0])}<${coded}>`;
    const out = r.buffer(Buffer.from(text)).toString(); n++;
    if (out === Buffer.from(text).toString()) bad('secret passed unblanked', { secret, enc, w, out });
    if (!r.finds(text)) bad('guess check missed it', { secret, enc, w });
    // a wrong guess must look the same as any other text
    const wrong = secret.slice(0, -1); if (!wrong.includes(secret) && r.text(`<${wrong}>`) !== `<${wrong}>`) {
      const a = (s) => s.replace(/[^a-z0-9]/gi, '').toLowerCase(); if (a(wrong) !== a(secret) && /[a-z0-9]$/i.test(secret)) bad('a partial guess is visible', { secret, out: r.text(`<${wrong}>`) });
    }
  }
  return n;
}

// ---------- addresses and paths ----------
async function addresses(until) {
  let n = 0; const s = core.normaliseSecret({ type: 'key', value: 'made-up-key-1', origins: ['https://api.test'], headers: ['X: {{value}}'], paths: ['/v1/items'] });
  const bits = ['/', '//', '\\', '..', '.', '%2e', '%2E%2e', '%252e', '%2f', ';', '\t', '\n', '?', '#', '@', ':', 'api.test', 'evil.test', 'https://', 'v1', 'items', 'admin', '%00', '%5c', ' ', '\u3002', '\uff0f', '%c0%ae', '%c0%af', '%09', '%0a', '%u002e', '\u2024'];
  const views = (p) => { // how servers may read a path
    const dec = (x) => { try { return decodeURIComponent(x); } catch { return Buffer.from(x.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))), 'latin1').toString('latin1').replace(/\u00c0\u00ae/g, '.').replace(/\u00c0\u00af/g, '/'); } };
    const out = new Set([p]); for (let i = 0; i < 2; i++) for (const x of [...out]) { out.add(dec(x)); out.add(x.replace(/\\/g, '/')); out.add(x.replace(/;[^/]*/g, '')); out.add(x.replace(/[\u0000-\u0020]/g, '')); }
    return [...out].map((x) => path.posix.normalize(x));
  };
  while (Date.now() < until) {
    const url = (rnd() < 0.8 ? 'https://api.test/v1/items' : '') + times(1 + int(7), () => pick(bits)).join(''); n++;
    let c; try { c = core.checkHttp(s, { method: 'GET', url, headers: [] }); } catch (e) { if (e.code) continue; bad('unexpected error', { url, e: e.stack }); }
    if (c.url.host !== 'api.test' || c.url.protocol !== 'https:') bad('other server', { url, to: c.url.href });
    for (const v of views(c.url.pathname)) if (v !== '/v1/items' && !v.startsWith('/v1/items/')) bad('path rule bypassed', { url, sent: c.url.pathname, seen: v });
  }
  return n;
}

// ---------- command patterns, compared with a slow but simple matcher ----------
async function commands(until) {
  let n = 0;
  const slow = (r, a) => (r === '' ? a === '' : r[0] === '*' ? times(a.length + 1, (i) => i).some((i) => slow(r.slice(1), a.slice(i))) : a[0] === r[0] && slow(r.slice(1), a.slice(1)));
  while (Date.now() < until) {
    const rule = times(1 + int(6), () => pick(['*', 'a', 'b', '-', 'ab'])).join(''); const arg = times(int(8), () => pick(['a', 'b', '-', 'ab'])).join(''); n++;
    let ok = true; try { core.checkCommand({ commands: [['/bin/echo', rule]] }, ['/bin/echo', arg]); } catch (e) { if (!e.code) bad('unexpected error', { rule, arg, e: e.stack }); ok = false; }
    if (ok !== (slow(rule, arg) && !(rule[0] === '*' && arg[0] === '-'))) bad('pattern matches wrongly', { rule, arg, ok });
    const evil = pick(['', '--c=', '-C', '@', 'x:', '--a=b,', 'file://', '--c=..', '(', '[', '<', 'b@', '-Fbody=x@', '{"f":"', '|', 'a!', '$', '#']) + pick(['/tmp/x', '/var/tmp/x', '/dev/shm/x', '/proc/1/environ', '/proc/self/environ', '/proc/99999/environ', '/dev/stdin', '/dev/fd/0', '/etc/../tmp/x', '//tmp//x', '/tmp']);
    try { core.checkCommand({ commands: [['/bin/echo', '*'], ['/bin/echo', '-*'], ['/bin/echo', '@*']] }, ['/bin/echo', evil]); bad('unsafe file accepted', { evil }); } catch (e) { if (!e.code) bad('unexpected error', { evil, e: e.stack }); }
  }
  return n;
}

// ---------- the running service ----------
function client(sock) {
  return new Promise((resolve, reject) => {
    const s = net.connect(sock, () => resolve(c)); const waiting = []; let buf = ''; const c = { s, raw: '', events: [], end: () => s.destroy(), call: (op, a = {}) => new Promise((ok, no) => { waiting.push([ok, no]); s.write(`${JSON.stringify({ ...a, op })}\n`); }) };
    s.on('error', reject); s.on('close', () => waiting.splice(0).forEach(([, no]) => no(Object.assign(new Error('closed'), { code: 'closed' }))));
    s.on('data', (d) => { buf += d; c.raw = (c.raw + d).slice(-2e6); for (let i = buf.indexOf('\n'); i >= 0; i = buf.indexOf('\n')) { const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1); if (m.event) c.events.push(m); else { const w = waiting.shift(); if (w) { if (m.ok) w[0](m.result); else w[1](Object.assign(new Error(m.message), { code: m.code })); } } } });
  });
}
const SECRET = 'made-up-S3cret-value/77';
async function rig() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretclerk-attack-')); const seen = [];
  const web = http.createServer((q, r) => { let b = ''; q.on('data', (d) => { b += d; }); q.on('end', () => {
    seen.push({ url: q.url, method: q.method, headers: q.headers });
    const mode = int(9); const a = q.headers['x-key'] || '';
    if (mode === 0) { q.socket.destroy(); return; }
    if (mode === 1) { q.socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n'); return; }
    if (mode === 2) { q.socket.end(`HTTP/1.1 200 OK\r\nContent-Length: 50\r\nETag: ${a}\r\n\r\n${a}`); return; }
    if (mode === 3) { r.writeHead(200, { 'content-type': 'text/event-stream', link: a }); r.write(`data: ${a.slice(0, 5)}`); setTimeout(() => { r.write(`${a.slice(5)}\n\n`); if (rnd() < 0.5) r.end(); else r.destroy(); }, 3); return; }
    if (mode === 4) { r.writeHead(302, { location: `http://x.test/${encodeURIComponent(a)}` }); r.end(a); return; }
    if (mode === 5) { q.socket.end(`garbage ${a}\r\n\r\n`); return; }
    if (mode === 6) { q.socket.write('HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\n'); }
    r.end(JSON.stringify({ a, b: Buffer.from(a).toString('base64') }));
  }); });
  web.listen(0, '127.0.0.1'); await once(web, 'listening');
  const vault = new Vault({ dir }); const O = `http://127.0.0.1:${web.address().port}`;
  const A = path.join(dir, 'a'); const W = path.join(dir, 'o');
  serve(vault, { onLock: () => {}, role: 'agent' }).listen(A); serve(vault, { onLock: () => {} }).listen(W); const proxy = createProxy(vault).listen(0, '127.0.0.1'); await sleep(50);
  const owner = await client(W); await owner.call('unlock', { passphrase: 'made up phrase 1' }); const { token } = await owner.call('agent-add', { name: 'bot' });
  const put = async (name, s = {}, g = {}) => { await owner.call('put', { name, create: true, secret: { type: 'key', value: SECRET, approve: 'never', origins: [O], headers: ['X-Key: {{value}}'], methods: ['GET', 'POST'], ...s } }); await owner.call('grant', { agent: 'bot', name, ...g }); };
  await put('k'); await put('ask', { approve: 'always' });
  return { dir, vault, owner, token, put, O, A, seen, port: proxy.address().port, fresh: () => { vault.rates.clear(); vault.refusals.clear(); } };
}
const leaks = (t, x) => t.includes(SECRET) || t.includes(encodeURIComponent(SECRET)) || t.includes(Buffer.from(SECRET).toString('base64').slice(0, 28)) || t.includes('sha256');

async function messages(until) {
  const x = await rig(); let n = 0; process.on('uncaughtException', (e) => bad('the service crashed', { e: e.stack })); process.on('unhandledRejection', (e) => bad('the service crashed', { e: String(e && e.stack) }));
  const vals = () => pick([null, true, 0, -1, 1e999, '', 'k', 'ask', '__proto__', 'constructor', [], {}, [[]], ['a'], { length: 3 }, { toString: 1 }, x.token, `${x.O}/a`, 'GET', word(20), { type: 'Buffer', data: [1, 2] }, ['X: y'], ['accept: a\r\nb: c'], 'QUJD']);
  while (Date.now() < until) {
    x.fresh(); const c = await client(x.A);
    for (let i = 0; i < 12; i++) {
      const m = { op: pick(['http', 'http', 'http', 'login', 'run', 'list', 'status', 'reveal', 'put', 'overview', 'unlock', 'lock', 'watch', 'decide', 'log', '__proto__', 'toString']), token: x.token, name: 'k', url: `${x.O}/a`, method: 'GET', waitMs: 1 };
      for (let k = int(4); k > 0; k--) m[pick(['op', 'token', 'name', 'url', 'method', 'headers', 'body', 'argv', 'stdin', 'waitMs', 'passphrase', '__proto__'])] = vals();
      const { op, ...rest } = m; n++;
      const r = await Promise.race([c.call(op, rest).then((v) => ({ v }), (e) => ({ e })), sleep(8000).then(() => null)]);
      if (!r) bad('no answer', m);
      if (r.v && ['reveal', 'put', 'overview', 'unlock', 'lock', 'watch', 'decide', 'log'].includes(op)) bad('an agent did an owner action', m);
    }
    c.s.write(pick(['null\n', '[]\n', '"x"\n', '{\n', '\0\n', '1\n', '\n\n\n', '\xff\n'])); await sleep(2); if (leaks(c.raw, x)) bad('secret in an answer', { raw: c.raw.slice(-900) }); c.end();
  }
  const log = fs.readFileSync(path.join(x.dir, 'audit.jsonl'), 'utf8'); if (log.includes(SECRET) || log.includes(x.token)) bad('secret in the log', {});
  if (x.vault.running.size) bad('places are not given back', [...x.vault.running]); fs.rmSync(x.dir, { recursive: true }); return n;
}
async function proxy(until) {
  const x = await rig(); let n = 0; process.on('uncaughtException', (e) => bad('the service crashed', { e: e.stack })); process.on('unhandledRejection', (e) => bad('the service crashed', { e: String(e && e.stack) }));
  while (Date.now() < until) {
    x.fresh(); await Promise.all(times(6, async () => {
      const before = x.seen.length; const auth = rnd() < 0.8; n++;
      const lines = [`${pick(['GET', 'POST', 'DELETE', 'OPTIONS', 'CONNECT', 'TRACE', 'GET'])} ${pick(['/k/a', '/k/a', '/ask/a', '/k', '/', '/__proto__/a', '//k/a', `${x.O}/a`, '/k//evil.test/a', '/k/../ask/a', '/k/@evil.test', '*', '/k/a?b#c', '/none/a'])} HTTP/1.1`, 'Host: x',
        ...(auth ? [`${pick(['Authorization: Bearer ', 'x-api-key: ', 'X-Goog-Api-Key: '])}${x.token}`] : []), ...times(int(3), () => pick(['Cookie: a=b', 'X-Key: mine', 'Expect: 100-continue', 'Upgrade: websocket', 'Connection: Upgrade', 'Range: bytes=0-3', 'Accept: a', 'Content-Type: x', 'TE: trailers', 'Connection: x-key']))];
      const body = word(int(30), ALPHABETS[0]); lines.push(...pick([['Content-Length: ' + body.length], ['Transfer-Encoding: chunked'], ['Content-Length: 5', 'Content-Length: 6'], ['Content-Length: 3', 'Transfer-Encoding: chunked'], []]));
      const s = net.connect(x.port, '127.0.0.1'); let out = ''; s.on('data', (d) => { out += d; }); s.on('error', () => {});
      s.write(`${lines.join('\r\n')}\r\n\r\n${body}`); await Promise.race([once(s, 'close').catch(() => {}), sleep(5 + int(60))]); s.destroy();
      if (leaks(out, x)) bad('secret in an answer', { lines, out });
      const got = x.seen.slice(before); if (got.some((g) => g.headers.cookie || g.headers.range || g.headers.upgrade || JSON.stringify(g).includes(x.token))) bad('a forbidden header or the token reached the server', { lines, got });
    }));
  }
  await sleep(500); if ([...x.vault.running.values()].reduce((a, b) => a + b, 0) > 1) bad('places are not given back', [...x.vault.running]); fs.rmSync(x.dir, { recursive: true }); return n;
}
// Many agents' requests, answers and rule changes in random order: never more requests than were allowed.
async function races(until) {
  const x = await rig(); let n = 0; await x.owner.call('watch');
  while (Date.now() < until) {
    const name = `r${n++}`; const uses = 1 + int(4); const ask = rnd() < 0.6; let yes = 0; let handled = x.owner.events.length; const start = x.seen.length; x.fresh();
    await x.put(name, ask ? { approve: 'always' } : {}, { uses }); const cs = await Promise.all(times(6, () => client(x.A)));
    const jobs = cs.map((c) => c.call('http', { token: x.token, name, url: `${x.O}/${name}/${int(3)}`, waitMs: 5 + int(60) }).catch(() => {}));
    const killers = cs.map((c) => (rnd() < 0.2 ? sleep(int(20)).then(() => c.end()) : null)); let revoked = null;
    const deciding = (async () => { for (let i = 0; i < 12; i++) { await sleep(5); for (; handled < x.owner.events.length; handled++) { const allow = rnd() < 0.7; await x.owner.call('decide', { id: x.owner.events[handled].id, allow }).then(() => { if (allow) yes++; }, () => {}); } if (rnd() < 0.05 && revoked === null) { await x.owner.call('revoke', { agent: 'bot', name }); await sleep(20); revoked = x.seen.length; } } })();
    await Promise.all([...jobs, ...killers, deciding]); const sent = x.seen.filter((q, i) => i >= start && q.url.startsWith(`/${name}/`)).length; cs.forEach((c) => c.end());
    if (sent > uses) bad('used more often than allowed', { sent, uses }); if (ask && sent > yes) bad('used without a yes', { sent, yes });
    if (revoked !== null && x.seen.length > revoked) bad('used after access was removed', { name });
  }
  fs.rmSync(x.dir, { recursive: true }); return n;
}
// What the owner sees when asked must not hide or fake anything.
async function screen(until) {
  let n = 0; const tricky = ['\u00ad', '\u061c', '\u180e', '\u2800', '\u3164', '\u115f', '\uffa0', '\u00a0', '\u2003', '\u200b', '\u202e', '\u2066', '\ufe0f', '\u{e0041}', '\u001b[2J', '\u009b1A', '\r', '\ud800', '\u034f'];
  while (Date.now() < until && n < 5e4) { const t = pick(tricky); n++; if (core.printable(`a${t}b`).includes(t)) bad('invisible character shown as it is', { code: [...t].map((c) => c.codePointAt(0).toString(16)) }); }
  return n;
}

// A website login: the password and the changing session cookie, repeated by the server in every form it can think of.
async function logins(until) {
  let n = 0; let sid = ''; let old = ''; let enc = ''; let where = ''; const pass = word(12, ALPHABETS[0]) + word(6, ALPHABETS[3]) + '\u010d\u017e';
  const web = http.createServer((q, r) => { let b = ''; q.on('data', (d) => { b += d; }); q.on('end', () => {
    old = sid; const set = q.url === '/login' || rnd() < 0.3; if (set) sid = word(20 + int(20), ALPHABETS[0]);
    const all = ['password', 'cookie', 'old cookie'].map((k, i) => `${k}: ${ENC[enc]([pass, sid, old || sid][i])}`);
    r.writeHead(pick([200, 200, 302, 404]) && (q.url === '/login' ? 303 : 200), { ...(set ? { 'set-cookie': [`sid=${sid}; Path=/; HttpOnly`, 'lang=sl'] } : {}), location: `/?${encodeURIComponent(sid)}`, 'content-type': where === 'events' ? 'text/event-stream' : 'text/plain', etag: `"${sid}"` });
    const text = `${all.join('\n')}\n\n`; const cut = int(text.length); r.write(text.slice(0, cut) || ' '); setTimeout(() => r.end(text.slice(cut)), 1);
  }); }).listen(0, '127.0.0.1'); await once(web, 'listening');
  const x = await rig(); const O = `http://127.0.0.1:${web.address().port}`; enc = 'plain';
  await x.owner.call('put', { name: 'site', create: true, secret: { type: 'login', username: 'u', password: pass, approve: 'never', origins: [O], methods: ['GET', 'POST'], login: { path: '/login', body: 'u={{username}}&p={{password}}' } } }); await x.owner.call('grant', { agent: 'bot', name: 'site' });
  const c = await client(x.A);
  while (Date.now() < until) {
    x.fresh(); enc = pick(Object.keys(ENC)); where = pick(['events', 'text']); n++;
    let out; if (n === 1 || rnd() < 0.1) out = JSON.stringify(await c.call('login', { token: x.token, name: 'site' }));
    else if (rnd() < 0.5) { const res = await fetch(`http://127.0.0.1:${x.port}/site/a`, { headers: { authorization: `Bearer ${x.token}` } }); out = JSON.stringify([...res.headers]) + await res.text(); } else { const res = await c.call('http', { token: x.token, name: 'site', url: `${O}/a` }); out = JSON.stringify(res.headers) + Buffer.from(res.body, 'base64'); }
    for (const [k, v] of Object.entries({ pass, sid, old })) if (v && [v, ENC[enc](v)].some((f) => out.includes(f))) bad(`${k} visible`, { enc, where, v, out });
  }
  c.end(); fs.rmSync(x.dir, { recursive: true }); return n;
}
// Overload: a second process holds the vault, so its memory and its reaction time can be measured from outside.
async function target() {
  const x = await rig(); const { token: t2 } = await x.owner.call('agent-add', { name: 'b2' }); await x.owner.call('grant', { agent: 'b2', name: 'k' });
  const big = http.createServer((q, r) => { q.resume(); q.on('end', () => r.end(Buffer.alloc(4.9e6, 'b2-x%4'))); }).listen(0, '127.0.0.1'); await once(big, 'listening');
  await x.put('big', { origins: [`http://127.0.0.1:${big.address().port}`], desc: 'd'.repeat(20000) }); await x.owner.call('grant', { agent: 'b2', name: 'big' });
  setInterval(x.fresh, 200); process.send({ A: x.A, port: x.port, tokens: [x.token, t2], url: `http://127.0.0.1:${big.address().port}/`, dir: x.dir }); return new Promise(() => {});
}
async function overload(until) {
  const slowText = ['%', '\\', '&#0', '&#x0000000', '\\u00', '\\ud83d', '%25', 'a', 'QUFB', '1,'];
  for (const secret of [SECRET, 'aaaaaaaaaaaa', '!"#$%&/()=?', '\u010d\u0161\u017e\u010d\u0161\u017e1']) for (const t of slowText) {
    const r = core.makeRedactor([secret]); const text = Buffer.from(t.repeat(5e6 / t.length)); const t0 = Date.now(); r.buffer(text); if (Date.now() - t0 > 4000) bad('blanking is slow', { secret, t, ms: Date.now() - t0 });
  }
  const p = spawn(process.execPath, [__filename, '1', SEED, 'target'], { stdio: ['ignore', 'inherit', 'inherit', 'ipc'] }); let gone = false; p.on('exit', () => { gone = true; });
  const [x] = await once(p, 'message'); let n = 0; let worst = 0; const quiet = (e) => e;
  const kinds = {
    half: async () => { const cs = await Promise.all(times(90, () => client(x.A).catch(() => null))); cs.forEach((c) => c && c.s.write('x'.repeat(7.5e6))); await sleep(2500); cs.forEach((c) => c && c.end()); },
    unread: async () => { const c = await client(x.A); c.s.pause(); const line = `${JSON.stringify({ op: 'list', token: x.tokens[0] })}\n`; for (let i = 0; i < 20; i++) { c.s.write(line.repeat(1000)); await sleep(20); } c.end(); },
    bodies: () => Promise.all(times(16, (i) => new Promise((done) => { const q = http.request({ port: x.port, host: '127.0.0.1', path: '/big/', method: 'POST', agent: false, headers: { authorization: `Bearer ${x.tokens[i % 2]}` } }, (r) => { if (rnd() < 0.3) { r.pause(); setTimeout(() => { q.destroy(); done(); }, 500); } else { r.resume(); r.on('close', done); } }); q.on('error', done); q.end(Buffer.alloc(9.9e6, 'c3-')); }))),
    answers: async () => { const cs = await Promise.all(times(16, () => client(x.A))); await Promise.all(cs.map((c, i) => c.call('http', { token: x.tokens[i % 2], name: 'big', url: x.url }).catch(quiet))); cs.forEach((c) => c.end()); },
  };
  const end = Date.now() + SECONDS * 1000; void until;
  while (Date.now() < end || n < 4) { // every kind at least once
    const k = Object.keys(kinds)[(n + SEED) % 4]; n++; await Promise.race([kinds[k](), sleep(20000)]); const t0 = Date.now();
    const c = gone ? null : await client(x.A).catch(() => null); const s = c && await Promise.race([c.call('status').catch(() => null), sleep(10000).then(() => null)]); if (c) c.end(); worst = Math.max(worst, Date.now() - t0);
    if (!s || !s.unlocked) bad('the service died or froze', { k, gone });
    const peak = Number(/VmHWM:\s+(\d+)/.exec(fs.readFileSync(`/proc/${p.pid}/status`, 'utf8'))[1]) / 1000; if (peak > 700) bad('too much memory', { k, peak });
  }
  const peak = /VmHWM:\s+(\d+)/.exec(fs.readFileSync(`/proc/${p.pid}/status`, 'utf8'))[1]; console.log(`      overload: at most ${Math.round(peak / 1000)} MB, slowest reaction ${worst} ms`); p.kill(); fs.rmSync(x.dir, { recursive: true, force: true }); return n;
}

const PARTS = { blanking, addresses, commands, messages, proxy, races, screen, logins, overload, target };
if (PART) PARTS[PART](Date.now() + SECONDS * 1000).then((n) => { console.log(`ok    ${PART}: ${n} attacks`); process.exit(0); }, (e) => bad('the attack itself failed', { e: e.stack }));
else {
  console.log(`seed ${SEED}, ${SECONDS} seconds`); let failed = false;
  Promise.all(Object.keys(PARTS).filter((p) => p !== 'target').map(async (p) => { const c = spawn(process.execPath, [__filename, SECONDS, SEED, p], { stdio: 'inherit' }); if ((await once(c, 'exit'))[0]) failed = true; })).then(() => process.exit(failed ? 1 : 0));
}
