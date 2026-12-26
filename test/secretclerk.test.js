'use strict';
// Run: node --test test/
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { once } = require('node:events');
const core = require('../src/core');
const { Vault, serve } = require('../src/daemon');
const { createProxy } = require('../src/proxy');

const PASS = 'correct horse battery';
const SECRET = 'sk-live/Ab+9 "x"&7654321';
const code = (c) => (e) => e.code === c;

function client(sock) {
  return new Promise((resolve) => {
    const s = net.connect(sock, () => resolve(c)); const waiting = []; let buf = '';
    const c = { events: [], end: () => s.destroy(), call: (op, a = {}) => new Promise((ok, no) => { waiting.push([ok, no]); s.write(`${JSON.stringify({ ...a, op })}\n`); }) };
    s.on('data', (d) => {
      buf += d; let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1);
        if (m.event) c.events.push(m); else { const [ok, no] = waiting.shift(); if (m.ok) ok(m.result); else no(Object.assign(new Error(m.message), { code: m.code })); }
      }
    });
  });
}
const b64 = (v) => Buffer.from(v).toString('base64');
const until = async (f) => { for (let i = 0; i < 200; i++) { if (f()) return; await new Promise((r) => { setTimeout(r, 10); }); } assert.fail('timed out'); };
const text = (b64) => Buffer.from(b64, 'base64').toString();

async function setup(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretclerk-test-'));
  const seen = [];
  const web = http.createServer((q, r) => {
    let body = ''; q.on('data', (d) => { body += d; }); q.on('end', () => {
      seen.push({ url: q.url, method: q.method, headers: q.headers, body });
      if (q.url === '/redirect') { r.writeHead(302, { location: `http://evil.test/?k=${encodeURIComponent(SECRET)}` }); r.end(); return; }
      if (q.url === '/login') { r.writeHead(303, { 'set-cookie': 'sid=session-cookie-value; HttpOnly', location: '/home' }); r.end(); return; }
      const a = q.headers.authorization || '';
      r.end(['echo', a, Buffer.from(a).toString('base64'), Buffer.from(a).toString('hex'), encodeURIComponent(a), JSON.stringify(a), q.headers.cookie || ''].join('\n'));
    });
  }).listen(0, '127.0.0.1');
  await once(web, 'listening');
  const origin = `http://127.0.0.1:${web.address().port}`;
  const vault = new Vault({ dir }); const sock = path.join(dir, 's');
  const server = serve(vault, { onLock: () => {} }).listen(sock); await once(server, 'listening');
  const owner = await client(sock); await owner.call('unlock', { passphrase: PASS });
  const { token } = await owner.call('agent-add', { name: 'bot' });
  const agent = await client(sock);
  t.after(() => { owner.end(); agent.end(); server.close(); web.close(); web.closeAllConnections(); fs.rmSync(dir, { recursive: true }); });
  const put = async (name, secret, g = {}) => {
    await owner.call('put', { name, create: true, secret: { type: 'key', value: SECRET, approve: 'never', ...secret } });
    await owner.call('grant', { agent: 'bot', name, ...g });
  };
  const use = (op, name, a = {}) => agent.call(op, { token, name, ...a });
  return { dir, seen, origin, vault, sock, owner, agent, token, put, use };
}

test('RFC 6238 codes', () => {
  const t = core.parseTotp('otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8');
  assert.equal(core.totp(t, 59e3), '94287082');
  assert.equal(core.totp(t, 1111111109e3), '07081804');
});

test('blanking covers common encodings at every base64 alignment', () => {
  const r = core.makeRedactor([SECRET]);
  for (const pre of ['', 'a', 'ab', 'abc', 'Bearer ']) {
    for (const post of ['', 'z', 'zz']) {
      for (const enc of ['base64', 'base64url']) {
        const out = r.text(Buffer.from(pre + SECRET + post).toString(enc));
        assert.ok(out.includes(core.MARK), `${pre}|${post}|${enc}`);
        assert.ok(!Buffer.from(out.replace(core.MARK, ''), 'base64').toString().includes('live'));
      }
    }
  }
  assert.equal(r.text('nothing here é'), 'nothing here é');
});

test('blanking sees through common disguises, but gives no hint about partial guesses', () => {
  const v = 'Zq7-made-up-value-91x'; const b = Buffer.from(v); const r = core.makeRedactor([v]);
  const all = {
    reverse: [...v].reverse().join(''), twice: Buffer.from(b.toString('base64')).toString('base64'), spaced: [...v].join(' '), upper: v.toUpperCase(),
    utf16: b.toString('utf16le') && Buffer.from(v, 'utf16le').toString('latin1'), utf16b64: Buffer.from(v, 'utf16le').toString('base64'),
    html: [...b].map((c) => `&#${c};`).join(''), json: [...b].map((c) => `\\u00${c.toString(16)}`).join(''), pct: [...b].map((c) => `%${c.toString(16)}`).join(''),
    hex: [...b].map((c) => c.toString(16)).join(':'), wrapped: b.toString('base64').replace(/(.{5})/g, '$1\n'),
  };
  for (const [k, s] of Object.entries(all)) { const out = r.text(`<${s}>`); assert.ok(out.includes(core.MARK) && out.length < 40, `${k}: ${out}`); }
  assert.equal(r.text(v.slice(0, -1)), v.slice(0, -1));
  const big = 'lorem ipsum 0123 '.repeat(300000); const t0 = Date.now(); assert.equal(r.text(big), big); assert.ok(Date.now() - t0 < 10000);
});

test('vault file: encrypted, private, rejects wrong passphrase and tampering', async (t) => {
  const x = await setup(t);
  await x.put('k', { origins: [x.origin], headers: ['Authorization: Bearer {{value}}'] });
  const f = path.join(x.dir, 'vault.json'); const raw = fs.readFileSync(f, 'utf8');
  assert.ok(!raw.includes('sk-live') && !raw.includes('Authorization'));
  assert.equal(fs.statSync(f).mode & 0o777, 0o600);
  await assert.rejects(new Vault({ dir: x.dir }).auth('wrong passphrase!'), code('auth'));
  await x.owner.call('passwd', { passphrase: 'another long passphrase' });
  await assert.rejects(new Vault({ dir: x.dir }).auth(PASS), code('auth'));
  const v = new Vault({ dir: x.dir }); await v.auth('another long passphrase');
  assert.equal(v.data.secrets.k.value, SECRET);
  const j = JSON.parse(fs.readFileSync(f)); j.ct = `AAAA${j.ct.slice(4)}`; fs.writeFileSync(f, JSON.stringify(j));
  await assert.rejects(new Vault({ dir: x.dir }).auth('another long passphrase'), code('auth'));
});

test('http: secret reaches the server, never the agent', async (t) => {
  const x = await setup(t);
  await x.put('k', { origins: [x.origin], headers: ['Authorization: Bearer {{value}}'], paths: ['/v1'] , methods: ['GET'] });
  const r = await x.use('http', 'k', { url: `${x.origin}/v1/a` });
  assert.equal(x.seen[0].headers.authorization, `Bearer ${SECRET}`);
  assert.ok(text(r.body).startsWith('echo'));
  assert.ok(!/live|7654321/.test(text(r.body)), text(r.body));
  const n = x.seen.length;
  for (const a of [
    { url: 'http://evil.test/v1/a' }, { url: `${x.origin}@evil.test/v1` }, { url: `${x.origin}/v2` }, { url: `${x.origin}/v1x` },
    { url: `${x.origin}/v1/../admin` }, { url: `${x.origin}/v1/%2e%2e/admin` }, { url: `${x.origin}/v1/..%2fadmin` },
    { url: `${x.origin}/v1/a`, method: 'POST' }, { url: `${x.origin}/v1/a`, headers: ['Authorization: x'] },
    { url: `${x.origin}/v1/a`, headers: ['Range: bytes=0-3'] }, { url: `${x.origin}/v1/a`, headers: ['X-HTTP-Method-Override: DELETE'] },
  ]) await assert.rejects(x.use('http', 'k', a), code('denied'), JSON.stringify(a));
  assert.equal(x.seen.length, n);
});

test('http: redirects are not followed and are blanked', async (t) => {
  const x = await setup(t);
  await x.put('k', { origins: [x.origin], headers: ['X-Key: {{value}}'] });
  const r = await x.use('http', 'k', { url: `${x.origin}/redirect` });
  assert.equal(r.status, 302); assert.match(r.headers.join(), /evil\.test\/\?k=\[hidden/);
});

test('login: form is filled in, the session cookie stays in the vault', async (t) => {
  const x = await setup(t);
  await x.put('site', { type: 'login', username: 'bot@x.eu', password: 'p&ss=word1', totp: 'GEZDGNBVGY3TQOJQ', origins: [x.origin], login: { path: '/login', body: 'u={{username}}&p={{password}}&c={{totp}}' } });
  await assert.rejects(x.use('http', 'site', { url: `${x.origin}/home` }), code('denied'));
  const l = await x.use('login', 'site');
  assert.ok(!JSON.stringify(l).includes('session-cookie'));
  const sent = new URLSearchParams(x.seen[0].body);
  assert.equal(sent.get('p'), 'p&ss=word1'); assert.match(sent.get('c'), /^\d{6}$/);
  const r = await x.use('http', 'site', { url: `${x.origin}/home` });
  assert.equal(x.seen[1].headers.cookie, 'sid=session-cookie-value');
  assert.ok(!text(r.body).includes('session-cookie'));
});

test('run: only listed commands, clean environment, blanked output', async (t) => {
  const x = await setup(t);
  const script = path.join(x.dir, 'tool.sh'); fs.writeFileSync(script, '#!/bin/sh\necho hi\n', { mode: 0o755 });
  await x.put('k', { env: ['KEY={{value}}'], commands: ['/usr/bin/env', '/usr/bin/printenv *', '/usr/bin/cat -', '/usr/bin/cat *', script, '["/usr/bin/base64","-w0","/proc/self/environ"]'] });
  process.env.LEAKY = 'from-daemon';
  const r = await x.use('run', 'k', { argv: ['/usr/bin/env'] });
  assert.match(text(r.stdout), /KEY=\[hidden/); assert.ok(!text(r.stdout).includes('LEAKY'));
  assert.equal(text((await x.use('run', 'k', { argv: ['/usr/bin/cat', '-'], stdin: Buffer.from('hi').toString('base64') })).stdout), 'hi');
  const mine = path.join(x.dir, 'mine'); fs.writeFileSync(mine, 'x');
  for (const argv of [['/usr/bin/id'], ['env'], ['/usr/bin/env', 'sh'], ['/usr/bin/printenv', '--null'], [script],
    ['/usr/bin/cat', mine], ['/usr/bin/cat', mine.slice(1)], ['/usr/bin/cat', '/usr/../etc/passwd'], ['/usr/bin/base64', '-w0', '/proc/self/environ'], []]) {
    await assert.rejects(x.use('run', 'k', { argv }), code('denied'), argv.join(' '));
  }
});

test('approval: once, window, refusal, exact request, hang-up', async (t) => {
  const x = await setup(t);
  await x.put('k', { origins: [x.origin], headers: ['X-Key: {{value}}'], methods: ['GET', 'POST'], approve: 'writes' });
  await x.owner.call('watch');
  const post = (b, waitMs = 0) => x.use('http', 'k', { url: `${x.origin}/p`, method: 'POST', body: Buffer.from(b).toString('base64'), waitMs });
  await x.use('http', 'k', { url: `${x.origin}/p` }); // reading needs no approval
  await assert.rejects(post('one'), code('pending'));
  await assert.rejects(post('one'), code('pending'));
  await until(() => x.owner.events.length); assert.equal(x.owner.events.length, 1);
  assert.match(x.owner.events[0].detail, /one/);
  await assert.rejects(x.agent.call('decide', { id: x.owner.events[0].id, allow: true }), code('auth'));
  await x.owner.call('decide', { id: x.owner.events[0].id, allow: true });
  await assert.rejects(post('two'), code('pending')); // other body, other request
  assert.equal((await post('one')).status, 200);
  await assert.rejects(post('one'), code('pending')); // used up
  const no = post('three', 5000); await until(() => x.owner.events.some((e) => /three/.test(e.detail)));
  await x.owner.call('decide', { id: x.owner.events.find((e) => /three/.test(e.detail)).id, allow: false });
  await assert.rejects(no, code('denied'));
  // an agent that hung up: nothing is sent on its behalf
  const n = x.seen.length; const gone = await client(x.sock);
  gone.call('http', { token: x.token, name: 'k', url: `${x.origin}/p`, method: 'POST', body: Buffer.from('four').toString('base64'), waitMs: 5000 }).catch(() => {});
  await until(() => x.owner.events.some((e) => /four/.test(e.detail))); gone.end(); await new Promise((r) => { setTimeout(r, 50); });
  await x.owner.call('decide', { id: x.owner.events.find((e) => /four/.test(e.detail)).id, allow: true });
  await new Promise((r) => { setTimeout(r, 100); }); assert.equal(x.seen.length, n);
  assert.equal((await post('four')).status, 200);
  await assert.rejects(post('five'), code('pending')); await until(() => x.owner.events.some((e) => /five/.test(e.detail)));
  await x.owner.call('decide', { id: x.owner.events.find((e) => /five/.test(e.detail)).id, allow: true, windowMs: 60e3 });
  assert.equal((await post('six')).status, 200);
  await x.owner.call('put', { name: 'k', secret: { desc: 'changed' } }); // a changed secret ends the window
  await assert.rejects(post('seven'), code('pending'));
});

test('access per agent: other agents, uses, expiry, revoke, bad token', async (t) => {
  const x = await setup(t);
  const s = { origins: [x.origin], headers: ['X-Key: {{value}}'] };
  await x.put('k', s, { uses: 2 }); await x.put('short', s, { forMs: 30 });
  const go = (name = 'k') => x.use('http', name, { url: `${x.origin}/` });
  const { token: other } = await x.owner.call('agent-add', { name: 'other' });
  assert.deepEqual(await x.agent.call('list', { token: other }), []);
  await assert.rejects(x.agent.call('http', { token: other, name: 'k', url: x.origin }), code('denied'));
  await assert.rejects(x.agent.call('list', { token: 'nope' }), code('auth'));
  await go(); await go(); await assert.rejects(go(), code('denied'));
  await new Promise((r) => { setTimeout(r, 40); }); await assert.rejects(go('short'), code('denied'));
  await x.owner.call('grant', { agent: 'bot', name: 'k' }); await go();
  await x.owner.call('revoke', { agent: 'bot', name: 'k' }); await assert.rejects(go(), code('denied'));
  for (const op of ['put', 'reveal', 'overview', 'grant', 'log', 'agent-add', 'watch', 'passwd']) await assert.rejects(x.agent.call(op, { name: 'k' }), code('auth'), op);
  assert.ok(!JSON.stringify(await x.agent.call('list', { token: x.token })).includes('sk-live'));
});

test('agent socket: agents work, the passphrase is not even tried', async (t) => {
  const x = await setup(t); await x.put('k', { origins: [x.origin], headers: ['X-Key: {{value}}'] });
  const s = path.join(x.dir, 'agents'); const server = serve(x.vault, { role: 'agent', onLock: () => assert.fail('locked') }).listen(s); await once(server, 'listening');
  const a = await client(s); t.after(() => { a.end(); server.close(); });
  assert.equal((await a.call('http', { token: x.token, name: 'k', url: x.origin })).status, 200);
  for (const op of ['unlock', 'lock', 'reveal', 'watch', 'decide', 'agent-token']) await assert.rejects(a.call(op, { passphrase: PASS, name: 'k' }), code('denied'), op);
  const { token } = await x.owner.call('agent-token', { name: 'bot' });
  await assert.rejects(a.call('list', { token: x.token }), code('auth')); assert.equal((await a.call('list', { token })).length, 1);
});

test('audit log has every use and denial, no values', async (t) => {
  const x = await setup(t);
  await x.put('k', { origins: [x.origin], headers: ['X-Key: {{value}}'] });
  await x.use('http', 'k', { url: `${x.origin}/ok` });
  await assert.rejects(x.use('http', 'k', { url: 'https://evil.test/' }), code('denied'));
  await assert.rejects(x.use('http', 'k', { url: `${x.origin}/?q=${encodeURIComponent(SECRET)}` }), code('denied'));
  const log = JSON.stringify(await x.owner.call('log'));
  assert.match(log, /"used"/); assert.match(log, /evil\.test/); assert.ok(!/live|7654321/.test(log), log);
});

test('rules that make no sense are refused', () => {
  const ok = { type: 'key', value: SECRET, origins: ['https://a.eu'], headers: ['X: {{value}}'] };
  core.normaliseSecret(ok);
  for (const bad of [{ value: '123' }, { origins: ['https://a.eu/x'] }, { headers: [] }, { headers: ['Host: {{value}}'] }, { headers: ['X: {{password}}'] },
    { commands: ['gh api'], env: ['A={{value}}'] }, { commands: ['/usr/bin/gh'] }, { commands: ['/usr/bin/gh'], env: ['LD_PRELOAD={{value}}'] }, { approve: 'maybe' }]) {
    assert.throws(() => core.normaliseSecret({ ...ok, ...bad }), core.VaultError, JSON.stringify(bad));
  }
  assert.throws(() => core.normaliseSecret({ type: 'login', username: 'u', password: 'password', origins: ['https://a.eu'], login: { path: '//evil.test/x', body: 'p={{password}}' } }), core.VaultError);
  assert.equal(core.printable('a\u001b[2Jb\u202ec'), 'a\\u001b[2Jb\\u202ec');
});

test('https: works with a private CA, refuses an unknown certificate', async (t) => {
  const x = await setup(t);
  const [k, c] = ['key.pem', 'cert.pem'].map((f) => path.join(x.dir, f));
  require('node:child_process').execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', k, '-out', c, '-days', '2', '-subj', '/CN=test', '-addext', 'subjectAltName=IP:127.0.0.1'], { stdio: 'ignore' });
  let hits = 0;
  const web = require('node:https').createServer({ key: fs.readFileSync(k), cert: fs.readFileSync(c) }, (q, r) => { hits++; r.end(q.headers['x-key']); }).listen(0, '127.0.0.1');
  await once(web, 'listening'); t.after(() => { web.close(); web.closeAllConnections(); });
  const s = { origins: [`https://127.0.0.1:${web.address().port}`], headers: ['X-Key: {{value}}'] };
  await x.put('good', { ...s, ca: fs.readFileSync(c, 'utf8') }); await x.put('bad', s);
  await assert.rejects(x.use('http', 'bad', { url: s.origins[0] }), /self-signed/); assert.equal(hits, 0);
  assert.equal(text((await x.use('http', 'good', { url: s.origins[0] })).body), core.MARK);
});

test('MCP: new and old protocol, tools, errors, cancelling', async (t) => {
  const x = await setup(t);
  await x.put('k', { origins: [x.origin], headers: ['X-Key: {{value}}', 'Authorization: {{value}}'] });
  await x.put('ask', { origins: [x.origin], headers: ['X-Key: {{value}}'], approve: 'always' });
  await x.put('cmd', { env: ['K={{value}}'], commands: ['/usr/bin/env', '/usr/bin/cat'] });
  const p = require('node:child_process').spawn(path.join(__dirname, '..', 'src', 'secretclerk.js'), ['mcp'], { env: { ...process.env, SECRETCLERK_SOCKET: x.sock, SECRETCLERK_TOKEN: x.token } });
  t.after(() => p.kill());
  const got = new Map(); let buf = '';
  p.stdout.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const m = JSON.parse(buf.slice(0, i)); got.set(m.id, m); buf = buf.slice(i + 1); } });
  let id = 0;
  const post = (method, params) => { p.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params })}\n`); return id; };
  const rpc = async (method, params) => { const n = post(method, params); await until(() => got.has(n)); return got.get(n); };
  const meta = { _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': {} } };
  const tool = async (name, args) => (await rpc('tools/call', { name, arguments: args })).result;

  assert.deepEqual((await rpc('server/discover', meta)).result.supportedVersions, ['2026-07-28']);
  assert.equal((await rpc('tools/list', { _meta: { ...meta._meta, 'io.modelcontextprotocol/protocolVersion': '1900-01-01' } })).error.code, -32022);
  assert.equal((await rpc('tools/list', { _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' } })).error.code, -32602);
  const l = (await rpc('tools/list', meta)).result; assert.equal(l.resultType, 'complete'); assert.equal(l.tools.length, 4); assert.ok(l.ttlMs);
  assert.equal((await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {} })).result.protocolVersion, '2025-06-18');
  p.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\nnot json\n');
  assert.ok(!JSON.stringify(await tool('secretclerk_list', {})).includes('sk-live'));
  const h = await tool('secretclerk_http', { name: 'k', url: `${x.origin}/` });
  assert.equal(h.isError, false); assert.match(h.content[0].text, /^HTTP 200[^]*echo[^]*hidden/); assert.ok(!/live|7654321/.test(h.content[0].text));
  assert.equal(x.seen.at(-1).headers['x-key'], SECRET);
  assert.match((await tool('secretclerk_run', { name: 'cmd', argv: ['/usr/bin/env'] })).content[0].text, /exit code 0\n[^]*K=\[hidden/);
  assert.match((await tool('secretclerk_run', { name: 'cmd', argv: ['/usr/bin/cat'], stdin: 'x'.repeat(150000) })).content[0].text, /50000 more characters/);
  for (const [n, a] of [['secretclerk_http', { name: 'k', url: 'http://evil.test' }], ['secretclerk_http', {}], ['secretclerk_run', { name: 'cmd', argv: ['/bin/sh'] }], ['secretclerk_login', { name: 'nope' }]]) assert.equal((await tool(n, a)).isError, true, n);
  assert.equal((await rpc('tools/call', { name: 'reveal', arguments: {} })).error.code, -32602);
  // a cancelled request is not sent after a late yes
  await x.owner.call('watch'); const n = x.seen.length;
  const c = post('tools/call', { name: 'secretclerk_http', arguments: { name: 'ask', url: `${x.origin}/late` } });
  await until(() => x.owner.events.length);
  p.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: c } })}\n`);
  await new Promise((r) => { setTimeout(r, 100); });
  await x.owner.call('decide', { id: x.owner.events[0].id, allow: true });
  await rpc('ping', {}); assert.ok(!got.has(c)); assert.equal(x.seen.length, n);
  assert.equal((await tool('secretclerk_http', { name: 'ask', url: `${x.origin}/late` })).isError, false);
  p.stdin.end(); const [codeOut] = await once(p, 'exit'); assert.equal(codeOut, 0);
});

test('proxy: rules, blanking, streaming, approval, hang-up', async (t) => {
  const x = await setup(t);
  let closed = 0; const go = []; const seen = [];
  const api = http.createServer((q, r) => {
    let body = ''; q.on('data', (d) => { body += d; }); q.on('end', () => {
      seen.push({ url: q.url, headers: q.headers, body });
      r.on('close', () => { if (!r.writableFinished) closed++; });
      if (!q.url.startsWith('/v1/stream')) { r.writeHead(q.url === '/v1/bad' ? 429 : 200, { 'content-type': 'application/json', 'retry-after': '7', 'set-cookie': 'a=b' }); r.end(JSON.stringify({ got: q.headers.authorization })); return; }
      r.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8' });
      r.write('data: één\r\n\r\ndata: first\n\nda');
      go.push(() => { r.write(`ta: ${SECRET.slice(0, 9)}`); setTimeout(() => { r.write(`${SECRET.slice(9)}\n\n`); if (q.url !== '/v1/stream-cut') r.end('data: [DONE]'); else r.destroy(); }, 30); });
    });
  }).listen(0, '127.0.0.1');
  await once(api, 'listening');
  const proxy = createProxy(x.vault).listen(0, '127.0.0.1'); await once(proxy, 'listening');
  const base = `http://127.0.0.1:${proxy.address().port}`; x.vault.proxyUrl = base;
  t.after(() => { for (const s of [api, proxy]) { s.close(); s.closeAllConnections(); } });
  const llm = { origins: [`http://127.0.0.1:${api.address().port}`], headers: ['Authorization: Bearer {{value}}'], methods: ['GET', 'POST'], paths: ['/v1'] };
  await x.put('llm', llm); await x.put('ask', { ...llm, approve: 'always' });
  await x.put('two', { ...llm, origins: [...llm.origins, 'https://b.test'] });
  const auth = { authorization: `Bearer ${x.token}` };
  const post = (p, o = {}) => fetch(base + p, { method: 'POST', body: '{"q":1}', ...o, headers: { ...auth, 'content-type': 'application/json', ...o.headers } });

  assert.equal((await x.agent.call('list', { token: x.token })).find((s) => s.name === 'llm').baseUrl, `${base}/llm`);
  // the key is swapped, the token and unknown headers stay here
  let r = await post('/llm/v1/chat?x=1', { headers: { 'x-http-method-override': 'DELETE', cookie: 'c=1', 'anthropic-version': '2023-06-01' } });
  assert.equal(r.status, 200); assert.deepEqual(await r.json(), { got: `Bearer ${core.MARK}` }); assert.equal(r.headers.get('set-cookie'), null);
  assert.equal(seen[0].url, '/v1/chat?x=1'); assert.equal(seen[0].body, '{"q":1}'); assert.equal(seen[0].headers.authorization, `Bearer ${SECRET}`);
  assert.equal(seen[0].headers['anthropic-version'], '2023-06-01'); assert.ok(!JSON.stringify(seen[0]).includes(x.token));
  for (const h of ['x-http-method-override', 'cookie']) assert.equal(seen[0].headers[h], undefined);
  assert.equal((await fetch(`${base}/llm/v1/chat`, { headers: { 'x-api-key': x.token } })).status, 200);
  r = await post('/llm/v1/bad'); assert.equal(r.status, 429); assert.equal(r.headers.get('retry-after'), '7'); await r.text();
  // refused before anything is sent
  const n = seen.length;
  for (const [p, o, want] of [['/llm/v1/x', { headers: { authorization: 'Bearer no' } }, 401], ['/llm/v1/x', { headers: { authorization: `Bearer ${x.token.slice(0, -1)}${x.token.endsWith('A') ? 'B' : 'A'}` } }, 401],
    ['/llm/admin', {}, 403], ['/llm/v1/x', { method: 'DELETE' }, 403], ['/nope/v1/x', {}, 403], ['/two/v1/x', {}, 403], ['/llm', {}, 404], ['/llm/v1/x', { body: 'x'.repeat(11e6) }, 413]]) {
    const got = await post(p, o).then((q) => q.status, () => 413); // a client may notice the closed connection first
    assert.equal(got, want, p);
  }
  assert.equal(seen.length, n);

  // events arrive while the answer is still running, and a secret cut in two by the network is blanked
  r = await post('/llm/v1/stream'); const rd = r.body.getReader(); let out = '';
  const more = async () => { const d = await rd.read(); if (!d.done) out += Buffer.from(d.value).toString(); return !d.done; };
  while (!out.includes('first')) await more();
  assert.equal(out, 'data: één\r\n\r\ndata: first\n\n');
  go.shift()(); while (await more());
  assert.equal(out, `data: één\r\n\r\ndata: first\n\ndata: ${core.MARK}\n\ndata: [DONE]`);
  // an answer that breaks off does not look complete
  r = await post('/llm/v1/stream-cut'); go.shift()(); await assert.rejects(r.text());
  // hanging up stops the request to the server
  await until(() => closed === 1); const stop = new AbortController();
  r = await post('/llm/v1/stream', { signal: stop.signal }); stop.abort(); await until(() => closed === 2);

  // approval: the request waits; hanging up before the yes means nothing is sent
  await x.owner.call('watch'); const sent = seen.length;
  const quit = new AbortController(); const lost = post('/ask/v1/late', { signal: quit.signal }).catch(() => 'gone');
  await until(() => x.owner.events.length === 1); quit.abort(); await lost; await new Promise((q) => { setTimeout(q, 50); });
  await x.owner.call('decide', { id: x.owner.events[0].id, allow: true }); assert.equal(seen.length, sent);
  const ok = post('/ask/v1/ok'); await until(() => x.owner.events.length === 2);
  await x.owner.call('decide', { id: x.owner.events[1].id, allow: true }); assert.equal((await ok).status, 200);
  const no = post('/ask/v1/no'); await until(() => x.owner.events.length === 3);
  await x.owner.call('decide', { id: x.owner.events[2].id, allow: false }); assert.equal((await no).status, 403);

  // at most 8 at a time, and the places come free again
  const many = await Promise.all(Array.from({ length: 8 }, () => post('/llm/v1/stream')));
  assert.equal((await post('/llm/v1/chat')).status, 429);
  await until(() => go.length >= 8); go.splice(0).forEach((f) => { try { f(); } catch { /* that client hung up */ } });
  await Promise.all(many.map((q) => q.text())); await until(() => true);
  assert.equal((await post('/llm/v1/chat')).status, 200);
  const log = fs.readFileSync(path.join(x.dir, 'audit.jsonl'), 'utf8'); assert.ok(!log.includes(SECRET) && !log.includes(x.token));
  x.vault.key = null; assert.equal((await post('/llm/v1/chat')).status, 503);
});

test('guessing: a request that contains the secret is not sent and ends the access', async (t) => {
  const x = await setup(t);
  await x.put('k', { origins: [x.origin], headers: ['X-Key: {{value}}'], methods: ['GET', 'POST'] });
  const guesses = [...Array.from({ length: 1000 }, (_, i) => `guess-${i}`), SECRET].join('\n');
  await assert.rejects(x.use('http', 'k', { method: 'POST', url: `${x.origin}/`, body: b64(guesses) }), /suspended/);
  await assert.rejects(x.use('http', 'k', { url: `${x.origin}/` }), /suspended/);
  assert.equal(x.seen.length, 0);
  assert.equal((await x.agent.call('list', { token: x.token }))[0].expired, true);
  await x.owner.call('grant', { agent: 'bot', name: 'k' });
  assert.equal((await x.use('http', 'k', { url: `${x.origin}/` })).status, 200);
  assert.match(JSON.stringify(await x.owner.call('log')), /access suspended/);
  // a 2FA code is only blanked where it is sent, so a list of all codes shows nothing
  const s = core.normaliseSecret({ type: 'login', username: 'u', password: 'pass-word-1', totp: 'GEZDGNBVGY3TQOJQ', origins: ['https://a.test'], headers: ['Authorization: Basic {{basic}}'] });
  const f = core.fieldsOf(s);
  assert.equal(core.makeRedactor(core.sensitiveValues(s, f, 'http')).text(f.totp), f.totp);
  assert.equal(core.makeRedactor(core.sensitiveValues(s, f, 'login')).text(f.totp), core.MARK);
});

test('blanking: accented letters and symbols in escapes, Latin-1', () => {
  const ascii = (v) => JSON.stringify(v).replace(/[\u0080-\uffff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
  for (const v of ['geslo-\u010d\u0161\u017e-2026', '!\'&\u017e!\'&?', 'smile\ud83d\ude00word', 'M\u00fcnchen-77']) {
    const r = core.makeRedactor([v]);
    const entities = [...v].map((c) => `&#${c.codePointAt(0)};`).join('');
    for (const text of [v, ascii(v), entities, encodeURIComponent(v)]) assert.equal(r.text(`<${text}>`).replace(/"/g, ''), `<${core.MARK}>`, text);
  }
  assert.ok(!core.makeRedactor(['M\u00fcnchen-77']).buffer(Buffer.from('x M\u00fcnchen-77', 'latin1')).toString('latin1').includes('nchen'));
});

test('commands: crafted arguments are quick, hidden paths are checked', () => {
  const s = { commands: [['/bin/echo', '*-*-*-*x'], ['/bin/echo', 'to', '*']] };
  const t0 = Date.now();
  assert.throws(() => core.checkCommand(s, ['/bin/echo', `a${'-'.repeat(90000)}`]), code('denied'));
  assert.throws(() => core.checkCommand(s, ['/bin/echo', 'to', Array.from({ length: 1400 }, (_, i) => `-${i}${'a'.repeat(60)}/x`).join(',').slice(1)]), code('denied'));
  assert.ok(Date.now() - t0 < 2000);
  for (const a of ['/tmp/x', 'c=/tmp/x', '@/tmp/x', 'a:/tmp/not-there-yet', 'c=tmp/x']) assert.throws(() => core.checkCommand(s, ['/bin/echo', 'to', a]), code('denied'), a);
  for (const a of ['repos/a/b', '/etc/hostname', 'https://api.test/x', '{"a": "b/c"}']) core.checkCommand(s, ['/bin/echo', 'to', a]);
  core.checkCommand(s, ['/bin/echo', 'a-b-c-dx']);
});

test('limits: refusals, long requests, too many at once, too many per minute, log files stay', async (t) => {
  const x = await setup(t);
  await x.put('k', { origins: [x.origin], headers: ['X-Key: {{value}}'] }); await x.put('ask', { origins: [x.origin], headers: ['X-Key: {{value}}'], approve: 'always' });
  await x.owner.call('watch');
  await assert.rejects(x.use('http', 'ask', { url: `${x.origin}/${'a'.repeat(3000)}`, waitMs: 1000 }), /too long to show/);
  for (let i = 0; i < 3; i++) {
    const p = assert.rejects(x.use('http', 'ask', { url: `${x.origin}/${i}`, waitMs: 5000 }), code('denied'));
    await until(() => x.owner.events.length === i + 1); await x.owner.call('decide', { id: x.owner.events[i].id, allow: false }); await p;
  }
  await assert.rejects(x.use('http', 'ask', { url: `${x.origin}/4`, waitMs: 1000 }), /3 requests in a row/); assert.equal(x.owner.events.length, 3);
  const ends = Array.from({ length: 8 }, () => x.vault.begin('bot'));
  await assert.rejects(x.use('http', 'k', { url: `${x.origin}/` }), code('busy')); ends.forEach((e) => { e(); e(); });
  assert.equal(x.vault.running.size, 0);
  const res = await x.use('http', 'k', { url: `${x.origin}/` }); assert.ok(!res.headers.some((h) => h.startsWith('content-length')));
  // a full log file is put aside, not overwritten
  const file = path.join(x.dir, 'audit.jsonl');
  for (let i = 0; i < 3; i++) { fs.appendFileSync(file, `${JSON.stringify({ time: '2026-01-01T00:00:00Z', event: `old${i}`, pad: 'x'.repeat(5.1e6) })}\n`); x.vault.audit({ event: 'next' }); }
  assert.equal(x.vault.oldLogs().length, 3);
  x.vault.logBytes = 201e6; await assert.rejects(x.use('http', 'k', { url: `${x.origin}/` }), /log is full/);
  assert.ok((await x.owner.call('log', { clear: true })).length); assert.equal(x.vault.oldLogs().length, 0);
  assert.equal((await x.use('http', 'k', { url: `${x.origin}/` })).status, 200);
  for (let i = 0; i < 300; i++) { try { x.vault.begin('bot')(); } catch { /* the limit */ } }
  await assert.rejects(x.use('http', 'k', { url: `${x.origin}/` }), /300 requests in a minute/);
});

test('second break-in round: paths, screen, servers that switch protocol, refused proxy requests are logged', async (t) => {
  const s = core.normaliseSecret({ type: 'key', value: 'made-up-key-1', origins: ['https://a.test'], headers: ['X: {{value}}'], paths: ['/v1'] });
  for (const p of ['/v1/%c0%ae%c0%ae/admin', '/v1/%20../admin', '/v1/%09../admin', '/v1/..%20/admin', '/v1/%zz']) assert.throws(() => core.checkHttp(s, { method: 'GET', url: `https://a.test${p}`, headers: [] }), code('denied'), p);
  for (const p of ['/v1/my%20file.txt', '/v1/%C4%8Daj', '/v1/a.b...c']) core.checkHttp(s, { method: 'GET', url: `https://a.test${p}`, headers: [] });
  for (const a of ['(/proc/1/environ', '/dev/stdin', 'x=b@/tmp/x', '[/tmp/x]']) assert.throws(() => core.checkCommand({ commands: [['/bin/echo', '*']] }, ['/bin/echo', a]), code('denied'), a);
  for (const c of ['\u00ad', '\u061c', '\u2800', '\u00a0', '\u{e0041}']) assert.ok(!core.printable(`a${c}`).includes(c)); assert.equal(core.printable('\u010daj z mlekom'), '\u010daj z mlekom');
  const x = await setup(t);
  const web = http.createServer((q) => { q.socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n'); }).listen(0, '127.0.0.1'); await once(web, 'listening');
  const proxy = createProxy(x.vault).listen(0, '127.0.0.1'); await once(proxy, 'listening'); t.after(() => { web.close(); web.closeAllConnections(); proxy.close(); proxy.closeAllConnections(); });
  await x.put('k', { origins: [`http://127.0.0.1:${web.address().port}`], headers: ['X-Key: {{value}}'] });
  const t0 = Date.now(); await assert.rejects(x.use('http', 'k', { url: `http://127.0.0.1:${web.address().port}/` }), /another protocol/); assert.ok(Date.now() - t0 < 2000);
  assert.equal((await fetch(`http://127.0.0.1:${proxy.address().port}/other/x`, { headers: { authorization: `Bearer ${x.token}` } })).status, 403);
  const log = JSON.stringify(await x.owner.call('log')); assert.match(log, /local address/); assert.match(log, /"other"/);
});
