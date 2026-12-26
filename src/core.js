'use strict';
// Pure building blocks: encryption, templates, 2FA codes, blanking, and the rules for what a secret may be used for.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

class VaultError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}
const fail = (code, message) => { throw new VaultError(code, message); };

// ---------- encryption: scrypt + AES-256-GCM ----------
const KDF = { name: 'scrypt', N: 1 << 17, r: 8, p: 1 };

function deriveKey(passphrase, kdf) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(passphrase.normalize('NFC'), Buffer.from(kdf.salt, 'base64'), 32,
      { N: kdf.N, r: kdf.r, p: kdf.p, maxmem: 256 * kdf.N * kdf.r },
      (err, key) => (err ? reject(err) : resolve(key)));
  });
}
const newKdf = () => ({ ...KDF, salt: crypto.randomBytes(16).toString('base64') });
const aad = (kdf) => Buffer.from(JSON.stringify(['secretclerk', 1, kdf.name, kdf.N, kdf.r, kdf.p, kdf.salt]));

function seal(key, kdf, data) {
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
  c.setAAD(aad(kdf));
  const ct = Buffer.concat([c.update(JSON.stringify(data), 'utf8'), c.final()]);
  return { v: 1, kdf, nonce: nonce.toString('base64'), tag: c.getAuthTag().toString('base64'), ct: ct.toString('base64') };
}

function unseal(key, file) {
  if (file.v !== 1) fail('error', `unknown vault version ${file.v}`);
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(file.nonce, 'base64'), { authTagLength: 16 });
    d.setAAD(aad(file.kdf));
    d.setAuthTag(Buffer.from(file.tag, 'base64'));
    return JSON.parse(Buffer.concat([d.update(Buffer.from(file.ct, 'base64')), d.final()]).toString('utf8'));
  } catch { return fail('auth', 'wrong passphrase, or the vault file is damaged'); }
}

// ---------- 2FA codes (RFC 6238) ----------
function parseTotp(input) {
  let secret = input.trim(); let digits = 6; let period = 30; let algorithm = 'sha1';
  if (/^otpauth:/i.test(secret)) {
    const u = new URL(secret);
    if (u.host.toLowerCase() !== 'totp') fail('error', 'only time-based (totp) codes are supported');
    secret = u.searchParams.get('secret') || '';
    digits = Number(u.searchParams.get('digits') || 6);
    period = Number(u.searchParams.get('period') || 30);
    algorithm = (u.searchParams.get('algorithm') || 'SHA1').toLowerCase();
  }
  secret = secret.replace(/[\s-]/g, '').replace(/=+$/, '').toUpperCase();
  if (!/^[A-Z2-7]{8,}$/.test(secret)) fail('error', 'the 2FA secret is not valid base32');
  if (![6, 7, 8].includes(digits) || !(period >= 10 && period <= 300) || !['sha1', 'sha256', 'sha512'].includes(algorithm)) {
    fail('error', 'unsupported 2FA settings');
  }
  return { secret, digits, period, algorithm };
}

function totp(t, now = Date.now()) {
  let bits = '';
  for (const ch of t.secret) bits += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(ch).toString(2).padStart(5, '0');
  const key = Buffer.from((bits.match(/.{8}/g) || []).map((b) => parseInt(b, 2)));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(now / 1000 / t.period)));
  const h = crypto.createHmac(t.algorithm, key).update(msg).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 10 ** t.digits).padStart(t.digits, '0');
}

// ---------- templates: {{value}}, {{username}}, {{password}}, {{totp}}, {{basic}} ----------
function fieldsOf(s) {
  const f = {};
  if (s.value) f.value = s.value;
  if (s.username) f.username = s.username;
  if (s.password) f.password = s.password;
  if (s.totp) f.totp = totp(s.totp);
  if (s.username && s.password) f.basic = Buffer.from(`${s.username}:${s.password}`).toString('base64');
  return f;
}
function expand(template, fields, encode = (x) => x) {
  return template.replace(/\{\{(\w+)\}\}/g, (_, k) => (Object.hasOwn(fields, k)
    ? encode(fields[k]) : fail('error', `{{${k}}} is not set on this secret`)));
}

// ---------- blanking secrets out of output ----------
const MARK = '[hidden by secretclerk]';
function variants(value) {
  const buf = Buffer.from(value, 'utf8');
  const out = new Set([value, encodeURIComponent(value), encodeURIComponent(value).replace(/%20/g, '+'),
    JSON.stringify(value).slice(1, -1), JSON.stringify(value).slice(1, -1).replace(/\//g, '\\/'),
    value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'),
    buf.toString('hex'), buf.toString('hex').toUpperCase()]);
  // base64 looks different depending on what precedes the value, so cover all three alignments
  // and drop the edge characters that also depend on neighbouring bytes.
  for (let pad = 0; pad < 3; pad++) {
    const b = Buffer.concat([Buffer.alloc(pad), buf]);
    const s = b.toString('base64').replace(/=+$/, '');
    const cut = s.slice(pad === 0 ? 0 : pad + 1, b.length % 3 === 0 ? undefined : -1);
    out.add(cut); out.add(cut.replace(/\+/g, '-').replace(/\//g, '_'));
  }
  return [...out];
}
// Second pass: read escapes (%41, \\u0041, \\x41, &#65;), then compare letters and digits only, in lower case.
// That catches spacing, line breaks, separators, changed case and UTF-16.
const TOKEN = /%([0-9a-f]{2})|\\u00([0-9a-f]{2})|\\x([0-9a-f]{2})|&#x0*([0-9a-f]{2});|&#0*(\d{2,3});|[^]/gi;
function simplify(s) {
  const chars = []; const from = []; const to = [];
  for (const m of s.matchAll(TOKEN)) {
    const hex = m[1] || m[2] || m[3] || m[4];
    const c = (hex ? String.fromCharCode(parseInt(hex, 16)) : m[5] ? String.fromCharCode(Number(m[5]) & 255) : m[0]).toLowerCase();
    if (/[a-z0-9\u0080-\u00ff]/.test(c)) { chars.push(c); from.push(m.index); to.push(m.index + m[0].length); }
  }
  return { text: chars.join(''), from, to };
}
function base32(buf) {
  const bits = [...buf].map((b) => b.toString(2).padStart(8, '0')).join('');
  return (bits.match(/.{5}/g) || []).map((b) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[parseInt(b, 2)]).join('');
}
function disguises(value) {
  const once = variants(value);
  return [...once, [...value].reverse().join(''), base32(Buffer.from(value)),
    ...variants(Buffer.from(value, 'utf16le').toString('latin1')).filter((v) => /^[\w+/-]+$/.test(v)),
    ...once.filter((v) => /^[\w+/-]+$/.test(v)).flatMap(variants)];
}
// Only whole values are blanked, never parts. Blanking parts would let an agent guess a secret
// one character at a time by watching which guesses disappear.
function makeRedactor(values) {
  const simple = [...new Set(values.filter((v) => v && v.length >= 6).flatMap(disguises)
    .map((v) => simplify(Buffer.from(v, 'utf8').toString('latin1')).text))].filter((v) => v.length >= 6);
  const second = (s) => {
    if (!simple.length) return s;
    const n = simplify(s); const hits = [];
    for (const v of simple) for (let i = n.text.indexOf(v); i >= 0; i = n.text.indexOf(v, i + 1)) hits.push([n.from[i], n.to[i + v.length - 1]]);
    if (!hits.length) return s;
    hits.sort((a, b) => a[0] - b[0]);
    let out = ''; let at = 0;
    for (const [a, b] of hits) { if (a >= at) out += s.slice(at, a) + MARK; else if (b <= at) continue; at = Math.max(at, b); }
    return out + s.slice(at);
  };
  const needles = [...new Set(values.filter((v) => v && v.length >= 6).flatMap(variants))]
    .map((v) => Buffer.from(v, 'utf8').toString('latin1')).filter((v) => v.length >= 6)
    .sort((a, b) => b.length - a.length);
  const raw = (s) => second(needles.reduce((acc, n) => acc.split(n).join(MARK), s));
  return {
    buffer: (b) => Buffer.from(raw(b.toString('latin1')), 'latin1'),
    text: (s) => Buffer.from(raw(Buffer.from(String(s), 'utf8').toString('latin1')), 'latin1').toString('utf8'),
  };
}
const sensitiveValues = (s, fields) => [s.value, s.password, s.totp && s.totp.secret, fields.totp, fields.basic];

// ---------- rules ----------
const NAME = /^[a-z0-9][a-z0-9._-]{0,62}$/;
const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'];
const RESERVED_HEADERS = ['host', 'cookie', 'content-length', 'transfer-encoding', 'connection', 'accept-encoding', 'range', 'expect', 'te', 'upgrade'];
const AGENT_HEADERS = ['accept', 'content-type', 'if-match', 'if-none-match', 'idempotency-key', 'anthropic-version', 'anthropic-beta', 'openai-beta'];

const strings = (v, what) => (Array.isArray(v) && v.every((x) => typeof x === 'string') ? v : fail('error', `${what} must be a list of text values`));

function parseHeader(line) {
  const m = /^([A-Za-z0-9-]+):\s*([^\r\n]+)$/.exec(line);
  if (!m) fail('error', `header must look like "Name: value": ${line}`);
  return [m[1].toLowerCase(), m[2]];
}

// Check and normalise a secret as entered by the owner.
function normaliseSecret(s) {
  if (!['key', 'login'].includes(s.type)) fail('error', 'type must be key or login');
  const o = {
    type: s.type, desc: String(s.desc || ''), origins: [], methods: [], paths: strings(s.paths || [], 'paths'),
    headers: strings(s.headers || [], 'headers'), commands: s.commands || [], env: strings(s.env || [], 'env'),
    approve: s.approve || 'always', ca: s.ca || '',
  };
  if (s.type === 'key') {
    if (!s.value || s.value.length < 6) fail('error', 'the value must be at least 6 characters, or it cannot be blanked reliably');
    o.value = s.value;
  } else {
    if (!s.username) fail('error', 'a login needs a username');
    if (!s.password || s.password.length < 6) fail('error', 'the password must be at least 6 characters, or it cannot be blanked reliably');
    o.username = s.username; o.password = s.password;
    if (s.totp) o.totp = typeof s.totp === 'string' ? parseTotp(s.totp) : s.totp;
  }
  if (!['always', 'writes', 'never'].includes(o.approve)) fail('error', 'approve must be always, writes or never');
  for (const raw of strings(s.origins || [], 'origins')) {
    let u; try { u = new URL(raw); } catch { fail('error', `not a URL: ${raw}`); }
    if (!['https:', 'http:'].includes(u.protocol) || u.pathname !== '/' || u.search || u.username) {
      fail('error', `origin must be only scheme, host and port, like https://api.example.com: ${raw}`);
    }
    o.origins.push(u.origin);
  }
  o.methods = strings(s.methods || [], 'methods').map((m) => m.toUpperCase());
  if (!o.methods.length) o.methods = ['GET', 'HEAD'];
  for (const m of o.methods) if (!METHODS.includes(m)) fail('error', `unknown method ${m}`);
  for (const p of o.paths) if (!p.startsWith('/')) fail('error', `path must start with /: ${p}`);

  const fields = fieldsOf(o);
  for (const h of o.headers) {
    const [name, value] = parseHeader(h);
    if (RESERVED_HEADERS.includes(name)) fail('error', `header ${name} cannot be set`);
    expand(value, fields);
  }
  if (!Array.isArray(o.commands)) fail('error', 'commands must be a list');
  o.commands = o.commands.map((c) => {
    const argv = Array.isArray(c) ? strings(c, 'command') : c.trim().startsWith('[') ? strings(JSON.parse(c), 'command') : c.trim().split(/\s+/);
    if (!argv.length || !argv[0].startsWith('/') || argv[0].includes('*')) fail('error', 'a command must start with a full path, without *');
    return argv;
  });
  for (const e of o.env) {
    const m = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s.exec(e);
    if (!m) fail('error', `env must look like NAME={{value}}: ${e}`);
    if (/^(PATH|HOME|IFS|ENV|BASH_ENV|NODE_OPTIONS|LD_.*|PYTHON.*|PERL.*)$/.test(m[1])) fail('error', `env ${m[1]} cannot be set`);
    expand(m[2], fields);
  }
  if (o.commands.length && !o.env.length) fail('error', 'commands also need env, for example GH_TOKEN={{value}}');
  if (s.login && (s.login.path || s.login.body)) {
    const { path: p, body } = s.login;
    if (o.type !== 'login' || !p || !p.startsWith('/') || !body) fail('error', 'a login form needs type login, a path and a body');
    if (o.origins.length !== 1) fail('error', 'a login form needs exactly one origin');
    if (new URL(p, o.origins[0]).origin !== o.origins[0]) fail('error', 'the login path must stay on the same origin');
    expand(body, fields);
    o.login = { path: p, body };
  }
  if (!o.origins.length && !o.commands.length) fail('error', 'nothing could use this secret: give it an origin or a command');
  if (o.origins.length && !o.headers.length && !o.login) fail('error', 'an origin also needs a header (or a login form) that says where the secret goes');
  return o;
}

// What agents and lists may see.
function publicView(name, s) {
  return {
    name, type: s.type, desc: s.desc, username: s.username, totp: !!s.totp, origins: s.origins, methods: s.methods,
    paths: s.paths, commands: s.commands, login: !!s.login, approve: s.approve,
  };
}

function checkHttp(s, { method, url, headers }) {
  let u; try { u = new URL(url); } catch { fail('denied', 'not a valid URL'); }
  if (u.username || u.password) fail('denied', 'no username or password allowed in the URL');
  if (!s.origins.includes(u.origin)) fail('denied', `this secret may not be sent to ${u.origin}`);
  if (!s.methods.includes(method)) fail('denied', `method ${method} is not allowed for this secret`);
  if (s.paths.length) {
    // Servers disagree on what these mean, so a path rule could be bypassed with them.
    if (/%2f|%5c|%2e|%00|%25|\/\/|;/i.test(u.pathname)) fail('denied', 'unusual characters in the path');
    const ok = s.paths.some((p) => u.pathname === p || u.pathname.startsWith(p.endsWith('/') ? p : `${p}/`));
    if (!ok) fail('denied', `path ${u.pathname} is not allowed for this secret`);
  }
  const injected = s.headers.map((h) => parseHeader(h)[0]);
  const out = {};
  for (const h of headers) {
    const [name, value] = parseHeader(h);
    if (!AGENT_HEADERS.includes(name) || injected.includes(name)) fail('denied', `agents may only set these headers: ${AGENT_HEADERS.join(', ')}`);
    out[name] = value;
  }
  u.hash = '';
  return { url: u, headers: out };
}

function argMatches(rule, arg) {
  if (!rule.includes('*')) return rule === arg;
  if (rule.startsWith('*') && arg.startsWith('-')) return false; // a wildcard must not turn into an option
  if (arg.split('/').includes('..')) return false;
  const re = rule.split('*').map((p) => p.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[^]*');
  return new RegExp(`^${re}$`).test(arg);
}

// Nobody but root may be able to change the file, otherwise an agent could swap the program and take the secret.
function rootOnly(file) {
  const parts = [file, fs.realpathSync(file)].flatMap((p) => {
    const out = []; for (let d = p; ; d = path.dirname(d)) { out.push(d); if (d === path.dirname(d)) return out; }
  });
  return parts.every((p) => { const st = fs.statSync(p); return st.uid === 0 && !(st.mode & 0o022); });
}

function checkCommand(s, argv) {
  const rule = s.commands.find((r) => r.length === argv.length && r.every((a, i) => argMatches(a, argv[i])));
  if (!rule) fail('denied', 'this command is not on the list for this secret');
  argv.forEach((a, i) => {
    if (a.includes('\0')) fail('denied', 'invalid character in the command');
    let ok; // commands run in /, so relative names count from there
    try { ok = rootOnly(path.resolve('/', a)); } catch (e) {
      if (i > 0 && ['ENOENT', 'ENOTDIR', 'ENAMETOOLONG'].includes(e.code)) return; // an argument that merely looks like a path, such as an API route
      fail('denied', `cannot check ${a}`);
    }
    if (!ok) fail('denied', `${a} can be changed by non-root users, so it may not receive a secret`);
  });
}

const needsApproval = (s, kind, method) => (s.approve === 'always'
  || (s.approve === 'writes' && !(kind === 'http' && ['GET', 'HEAD'].includes(method))));

// Text from agents is shown in the owner's terminal: neutralise control and direction-changing characters.
const printable = (s) => String(s).replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g,
  (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);

module.exports = {
  VaultError, fail, deriveKey, newKdf, seal, unseal, parseTotp, totp, fieldsOf, expand, makeRedactor, sensitiveValues,
  NAME, AGENT_HEADERS, parseHeader, normaliseSecret, publicView, checkHttp, checkCommand, needsApproval, printable, MARK,
};
