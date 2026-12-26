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
// Second pass: read escapes (%41, \u0041, \x41, &#65;), then compare letters and digits only, in lower case.
// That catches spacing, line breaks, separators, changed case and UTF-16. Works on bytes, one per character.
const ESCAPE = /%([0-9a-f]{2})|\\x([0-9a-f]{2})|\\u(d[89ab][0-9a-f]{2})\\u(d[c-f][0-9a-f]{2})|\\u([0-9a-f]{4})|&#x([0-9a-f]{1,8});|&#(\d{1,8});/iy;
function simplify(s, keepAll = false) {
  const out = Buffer.allocUnsafe(s.length); const from = new Uint32Array(s.length); const to = new Uint32Array(s.length);
  let n = 0;
  const add = (byte, a, b) => {
    let c = byte;
    if (!keepAll) {
      if ((c >= 65 && c <= 90) || (c >= 0xc0 && c <= 0xde && c !== 0xd7)) c += 32;
      if (!((c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c >= 0x80)) return;
    }
    out[n] = c; from[n] = a; to[n] = b; n++;
  };
  for (let i = 0; i < s.length;) {
    const c = s.charCodeAt(i);
    if (c === 37 || c === 92 || c === 38) { // % \ &
      ESCAPE.lastIndex = i;
      const m = ESCAPE.exec(s);
      if (m) {
        const end = i + m[0].length;
        if (m[1] || m[2]) add(parseInt(m[1] || m[2], 16), i, end);
        else {
          const point = m[3] ? 0x10000 + ((parseInt(m[3], 16) & 1023) << 10) + (parseInt(m[4], 16) & 1023)
            : m[7] ? Number(m[7]) : parseInt(m[5] || m[6], 16);
          for (const byte of Buffer.from(point <= 0x10ffff ? String.fromCodePoint(point) : '')) add(byte, i, end);
        }
        i = end; continue;
      }
    }
    add(c, i, i + 1); i++;
  }
  return { text: out.latin1Slice(0, n), from, to };
}
function base32(buf) {
  const bits = [...buf].map((b) => b.toString(2).padStart(8, '0')).join('');
  return (bits.match(/.{5}/g) || []).map((b) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[parseInt(b, 2)]).join('');
}
function disguises(value) {
  const once = variants(value);
  const list = (codes) => (codes.length >= 6 ? codes.join('') : ''); // 109,97,100,101: separators do not count
  return [...once, [...value].reverse().join(''), base32(Buffer.from(value)),
    list([...Buffer.from(value)]), list([...value].map((c) => c.codePointAt(0))),
    value.replace(/[a-z]/gi, (c) => String.fromCharCode(c.charCodeAt(0) + (c.toLowerCase() < 'n' ? 13 : -13))),
    ...variants(Buffer.from(value, 'utf16le').toString('latin1')).filter((v) => /^[\w+/-]+$/.test(v)),
    ...once.flatMap(variants)];
}
// Only whole values are blanked, never parts. Blanking parts would let an agent guess a secret
// one character at a time by watching which guesses disappear.
function makeRedactor(values) {
  const used = [...new Set(values.filter((v) => v && v.length >= 6))];
  const bytes = (v) => Buffer.from(v, 'utf8').toString('latin1');
  // Some servers answer in Latin-1, where an accented letter is one byte instead of two.
  const latin = used.filter((v) => /[\u0080-\u00ff]/.test(v) && !/[^\u0000-\u00ff]/.test(v));
  const long = (list) => [...new Set(list)].filter((v) => v.length >= 6);
  const needles = long([...used.flatMap(variants).map(bytes), ...latin]).sort((a, b) => b.length - a.length);
  const simple = long([...used.flatMap(disguises).map(bytes), ...latin].map((v) => simplify(v).text));
  // Values with few letters and digits are compared with everything kept, after reading the escapes.
  const symbols = long(used.filter((v) => simplify(bytes(v)).text.length < 6).flatMap(disguises).map((v) => simplify(bytes(v), true).text));
  const pass = (s, wanted, keepAll) => {
    if (!wanted.length) return s;
    const n = simplify(s, keepAll); const hits = [];
    for (const v of wanted) for (let i = n.text.indexOf(v); i >= 0; i = n.text.indexOf(v, i + 1)) {
      const a = n.from[i]; const b = n.to[i + v.length - 1]; const last = hits[hits.length - 1];
      if (last && a >= last[0] && a < last[1]) last[1] = Math.max(last[1], b); else hits.push([a, b]);
    }
    if (!hits.length) return s;
    hits.sort((a, b) => a[0] - b[0]);
    const out = []; let at = 0;
    for (const [a, b] of hits) { if (a >= at) out.push(s.slice(at, a), MARK); else if (b <= at) continue; at = Math.max(at, b); }
    out.push(s.slice(at));
    return out.join('');
  };
  const raw = (s) => pass(pass(needles.reduce((acc, n) => acc.split(n).join(MARK), s), symbols, true), simple, false);
  return {
    buffer: (b) => Buffer.from(raw(b.toString('latin1')), 'latin1'),
    text: (s) => Buffer.from(raw(bytes(String(s))), 'latin1').toString('utf8'),
    finds: (s) => { const b = bytes(String(s)); return raw(b) !== b; },
  };
}
// A 2FA code is short, so it is blanked only where it was really sent. Otherwise an agent could find the
// current code by asking a server to repeat all possible ones.
const sensitiveValues = (s, fields, op) => [s.value, s.password, s.totp && s.totp.secret,
  (op === 'login' || [...s.headers, ...s.env].some((t) => t.includes('{{totp}}'))) && fields.totp, fields.basic];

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
    if (/%(2f|5c|2e|25|7f|[01][0-9a-f]|c[01]|e0%[89]|f0%8)|%(?![0-9a-f]{2})|\/\/|;|\/(\.|%20)+(\/|$)/i.test(u.pathname)) fail('denied', 'unusual characters in the path');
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
  // No regular expression here: with several * it could take hours on a crafted argument.
  const parts = rule.split('*'); const first = parts.shift(); const last = parts.pop();
  if (arg.length < first.length + last.length || !arg.startsWith(first) || !arg.endsWith(last)) return false;
  let at = first.length; const end = arg.length - last.length;
  for (const p of parts) {
    const i = arg.indexOf(p, at);
    if (i < 0 || i + p.length > end) return false;
    at = i + p.length;
  }
  return true;
}

// Nobody but root may be able to change the file, otherwise an agent could swap the program and take the secret.
function rootOnly(file) {
  const parts = [file, fs.realpathSync(file)].flatMap((p) => {
    const out = []; for (let d = p; ; d = path.dirname(d)) { out.push(d); if (d === path.dirname(d)) return out; }
  });
  return parts.every((p) => { const st = fs.statSync(p); return st.uid === 0 && !(st.mode & 0o022); });
}

// Paths can hide inside an argument: --config=/x, -C/x, @/x, a:/x. Commands run in /, so relative names count from there.
function pathsIn(arg) {
  const out = new Set([arg]);
  for (const p of arg.split(/[^\p{L}\p{N}._/@+~%-]+/u)) {
    if (p.includes('/')) out.add(p);
    for (let i = p.indexOf('@'); i >= 0; i = p.indexOf('@', i + 1)) out.add(p.slice(i + 1));
    if (/^[-@]/.test(p)) for (let i = 1; i <= Math.min(p.indexOf('/'), 64); i++) out.add(p.slice(i));
  }
  if (out.size > 500) fail('denied', 'too many paths in one argument');
  return [...out].map((p) => path.resolve('/', p));
}
// For something that does not exist (an API route, for example) the nearest folder that does exist counts,
// or an agent could create the file just after this check.
function safePath(file) {
  if (/^\/+(proc|sys|dev)(\/|$)/.test(file)) return false; // shows other commands and their secrets
  for (let p = file; ; p = path.dirname(p)) {
    try { return rootOnly(p); } catch (e) {
      if (!['ENOENT', 'ENOTDIR', 'ENAMETOOLONG'].includes(e.code) || p === '/') throw e;
    }
  }
}

function checkCommand(s, argv) {
  if (argv.reduce((n, a) => n + a.length, 0) > 100e3) fail('denied', 'the command is too long');
  const rule = s.commands.find((r) => r.length === argv.length && r.every((a, i) => argMatches(a, argv[i])));
  if (!rule) fail('denied', 'this command is not on the list for this secret');
  argv.forEach((a, i) => {
    if (a.includes('\0')) fail('denied', 'invalid character in the command');
    let ok;
    try { ok = i === 0 ? rootOnly(a) : pathsIn(a).every(safePath); } catch (e) { if (e instanceof VaultError) throw e; fail('denied', `cannot check ${a}`); }
    if (!ok) fail('denied', `${a} can be changed by non-root users, so it may not receive a secret`);
  });
}

const needsApproval = (s, kind, method) => (s.approve === 'always'
  || (s.approve === 'writes' && !(kind === 'http' && ['GET', 'HEAD'].includes(method))));

// Text from agents is shown in the owner's terminal: make every control, invisible and direction-changing character visible.
const printable = (s) => String(s).replace(/[\p{C}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800]|(?! )\p{Zs}/gu,
  (c) => `\\u${c.codePointAt(0).toString(16).padStart(4, '0')}`);

module.exports = {
  VaultError, fail, deriveKey, newKdf, seal, unseal, parseTotp, totp, fieldsOf, expand, makeRedactor, sensitiveValues,
  NAME, AGENT_HEADERS, parseHeader, normaliseSecret, publicView, checkHttp, checkCommand, needsApproval, printable, MARK,
};
