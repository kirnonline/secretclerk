'use strict';
// Node opens a debugger on this signal, which would hand the vault to any program of the same user.
process.on('SIGUSR1', () => {});
// Holds the unlocked vault and uses secrets on behalf of agents. Agents talk to it over a Unix socket.
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const path = require('node:path');
const core = require('./core');
const { execute } = require('./runner');
const { createProxy } = require('./proxy');

const { fail } = core;
const LIMIT = 5 * 1024 * 1024;
const APPROVAL_TTL = 10 * 60e3;
const PER_MINUTE = 300; // requests of one agent
const MAX_RUNNING = 8; // requests of one agent at the same time
const MAX_RUNNING_ALL = 16;
const MAX_REFUSALS = 3; // after this many in a row the owner is left alone for a while
const LOG_FILE = 5e6; const LOG_TOTAL = 200e6; const LOG_DAYS = 90;
// The local proxy passes bodies as they are, the socket as base64.
const bytes = (b) => (Buffer.isBuffer(b) ? b : Buffer.from(b || '', 'base64'));
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

class Vault {
  constructor({ dir, runnerSocket = null }) {
    this.file = path.join(dir, 'vault.json');
    this.logFile = path.join(dir, 'audit.jsonl');
    this.runnerSocket = runnerSocket;
    this.proxyUrl = null; // set when the local proxy is running
    this.key = null; this.kdf = null; this.data = null;
    this.pending = new Map(); // id -> request waiting for the owner
    this.once = new Map(); // exact request -> valid until
    this.windows = new Map(); // agent + secret -> valid until
    this.jars = new Map(); // agent + secret -> login cookies, memory only
    this.watchers = new Set();
    this.authQueue = Promise.resolve();
    this.running = new Map(); // agent -> requests being handled
    this.rates = new Map(); // agent -> { from, count }
    this.refusals = new Map(); // agent -> { count, until }
    this.logBytes = null; // size of the older log files
  }

  // ----- storage -----
  exists() { return fs.existsSync(this.file); }
  save() {
    const tmp = `${this.file}.tmp`;
    const fd = fs.openSync(tmp, 'w', 0o600);
    try { fs.writeFileSync(fd, JSON.stringify(core.seal(this.key, this.kdf, this.data))); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    fs.renameSync(tmp, this.file);
  }
  // Change the data and save; on a failed save the old state stays.
  commit(change) {
    const before = structuredClone(this.data);
    try { const r = change(this.data); this.save(); return r; } catch (e) { this.data = before; throw e; }
  }
  // Old log files are kept, so an agent cannot push its traces out by making many requests.
  oldLogs() {
    const dir = path.dirname(this.logFile);
    return fs.readdirSync(dir).filter((f) => /^audit[-.].*jsonl/.test(f) && f !== path.basename(this.logFile))
      .map((f) => { const file = path.join(dir, f); const st = fs.statSync(file); return { file, size: st.size, time: st.mtimeMs }; }).sort((x, y) => x.time - y.time);
  }
  audit(entry) {
    try {
      if (fs.statSync(this.logFile).size > LOG_FILE) {
        fs.renameSync(this.logFile, path.join(path.dirname(this.logFile), `audit-${Date.now()}-${crypto.randomBytes(3).toString('hex')}.jsonl`));
        for (const l of this.oldLogs()) if (l.time < Date.now() - LOG_DAYS * 86400e3) fs.rmSync(l.file);
        this.logBytes = null;
      }
    } catch (e) { if (e.code !== 'ENOENT') throw e; }
    fs.appendFileSync(this.logFile, `${JSON.stringify({ time: new Date().toISOString(), ...entry }).replace(/secretclerk_[\w-]{43}/g, '[agent token]')}\n`, { mode: 0o600 });
  }
  readLog(count) {
    let lines = [];
    for (const file of [this.logFile, ...this.oldLogs().map((l) => l.file).reverse()]) {
      if (lines.length >= count) break;
      if (fs.existsSync(file)) lines = [...fs.readFileSync(file, 'utf8').trim().split('\n').filter(Boolean), ...lines];
    }
    return lines.slice(-count).map((l) => JSON.parse(l));
  }

  // ----- owner -----
  // One attempt at a time and a pause after a wrong one, so guessing is slow.
  auth(passphrase) {
    const attempt = this.authQueue.then(async () => {
      if (typeof passphrase !== 'string') fail('auth', 'passphrase missing');
      try {
        if (!this.exists()) {
          if (passphrase.length < 12) fail('error', 'use a passphrase of at least 12 characters');
          this.kdf = core.newKdf();
          this.key = await core.deriveKey(passphrase, this.kdf);
          this.data = { secrets: {}, agents: {} };
          this.save();
          this.audit({ event: 'created' });
        } else {
          const file = JSON.parse(fs.readFileSync(this.file, 'utf8'));
          const key = await core.deriveKey(passphrase, file.kdf);
          const data = core.unseal(key, file);
          if (!this.key) { this.key = key; this.kdf = file.kdf; this.data = data; this.audit({ event: 'unlocked' }); }
        }
      } catch (e) {
        if (e.code === 'auth') { this.audit({ event: 'wrong passphrase' }); await new Promise((r) => { setTimeout(r, 1500); }); }
        throw e;
      }
    });
    this.authQueue = attempt.catch(() => {});
    return attempt;
  }

  secret(name) { return Object.hasOwn(this.data.secrets, name) ? this.data.secrets[name] : null; }
  agent(name) { return Object.hasOwn(this.data.agents, name) ? this.data.agents[name] : null; }
  needSecret(name) { return this.secret(name) || fail('error', `no secret called ${core.printable(name)}`); }
  needAgent(name) { return this.agent(name) || fail('error', `no agent called ${core.printable(name)}`); }
  forget(match) {
    for (const m of [this.windows, this.jars, this.once]) for (const k of m.keys()) if (match(JSON.parse(k))) m.delete(k);
    for (const [id, p] of this.pending) if (match([p.agent, p.secret])) this.settle(id, false);
  }

  admin(m) {
    switch (m.op) {
      case 'put': {
        if (!core.NAME.test(m.name || '')) fail('error', 'names use lowercase letters, numbers, dot, dash and underscore');
        const old = this.secret(m.name);
        if (m.create && old) fail('error', `${m.name} already exists, use edit`);
        if (!m.create && !old) fail('error', `no secret called ${m.name}`);
        const next = core.normaliseSecret({ ...(old || {}), ...m.secret });
        this.commit((d) => { d.secrets[m.name] = next; });
        this.forget(([, s]) => s === m.name);
        this.audit({ event: m.create ? 'secret added' : 'secret changed', secret: m.name });
        return core.publicView(m.name, next);
      }
      case 'rm':
        this.needSecret(m.name);
        this.commit((d) => { delete d.secrets[m.name]; for (const a of Object.values(d.agents)) delete a.secrets[m.name]; });
        this.forget(([, s]) => s === m.name);
        this.audit({ event: 'secret removed', secret: m.name });
        return {};
      case 'reveal': {
        const s = this.needSecret(m.name);
        this.audit({ event: 'revealed to owner', secret: m.name });
        const { basic, ...fields } = core.fieldsOf(s);
        return fields;
      }
      case 'overview':
        return {
          secrets: Object.entries(this.data.secrets).map(([n, s]) => core.publicView(n, s)),
          agents: Object.entries(this.data.agents).map(([name, a]) => ({ name, secrets: a.secrets })),
        };
      case 'agent-add': {
        if (!core.NAME.test(m.name || '')) fail('error', 'names use lowercase letters, numbers, dot, dash and underscore');
        if (this.agent(m.name)) fail('error', `${m.name} already exists`);
        const token = `secretclerk_${crypto.randomBytes(32).toString('base64url')}`;
        this.commit((d) => { d.agents[m.name] = { token: sha(token), secrets: {} }; });
        this.audit({ event: 'agent added', agent: m.name });
        return { token };
      }
      case 'agent-token': { // new token, same access
        this.needAgent(m.name);
        const token = `secretclerk_${crypto.randomBytes(32).toString('base64url')}`;
        this.commit((d) => { d.agents[m.name].token = sha(token); });
        this.audit({ event: 'agent token replaced', agent: m.name });
        return { token };
      }
      case 'agent-rm':
        this.needAgent(m.name);
        this.commit((d) => { delete d.agents[m.name]; });
        this.forget(([a]) => a === m.name);
        this.audit({ event: 'agent removed', agent: m.name });
        return {};
      case 'grant': {
        this.needAgent(m.agent); this.needSecret(m.name);
        const okNumber = (n) => n == null || (Number.isSafeInteger(n) && n > 0);
        if (!okNumber(m.forMs) || !okNumber(m.uses)) fail('error', 'time and uses must be positive');
        const g = { expires: m.forMs ? Date.now() + m.forMs : null, uses: m.uses ?? null };
        this.commit((d) => { d.agents[m.agent].secrets[m.name] = g; });
        this.audit({ event: 'access given', agent: m.agent, secret: m.name, ...g });
        return g;
      }
      case 'revoke':
        this.needAgent(m.agent); this.needSecret(m.name);
        this.commit((d) => { delete d.agents[m.agent].secrets[m.name]; });
        this.forget(([a, s]) => a === m.agent && s === m.name);
        this.audit({ event: 'access removed', agent: m.agent, secret: m.name });
        return {};
      case 'decide': {
        const p = this.pending.get(m.id) || fail('error', 'that request is gone (expired or already answered)');
        const windowMs = Number.isSafeInteger(m.windowMs) && m.windowMs > 0 ? Math.min(m.windowMs, 24 * 3600e3) : 0;
        this.audit({ event: m.allow ? 'approved' : 'refused', agent: p.agent, secret: p.secret, what: p.what, windowMs: windowMs || undefined });
        if (m.allow && windowMs) this.windows.set(JSON.stringify([p.agent, p.secret]), Date.now() + windowMs);
        else if (m.allow) this.once.set(p.key, Date.now() + APPROVAL_TTL);
        const r = this.refusals.get(p.agent) || { count: 0 };
        if (m.allow) this.refusals.delete(p.agent); else this.refusals.set(p.agent, { count: r.count + 1, until: Date.now() + APPROVAL_TTL });
        this.settle(m.id, !!m.allow);
        return {};
      }
      case 'passwd':
        if (typeof m.passphrase !== 'string' || m.passphrase.length < 12) fail('error', 'use a passphrase of at least 12 characters');
        return (async () => {
          const kdf = core.newKdf(); const key = await core.deriveKey(m.passphrase, kdf);
          this.kdf = kdf; this.key = key; this.save();
          this.audit({ event: 'passphrase changed' });
          return {};
        })();
      case 'log': {
        if (m.clear) {
          for (const l of this.oldLogs()) fs.rmSync(l.file);
          this.logBytes = null;
          this.audit({ event: 'older log files removed' });
        }
        return this.readLog(Math.min(Math.max(Number(m.count) || 30, 1), 20000));
      }
      default: return fail('error', 'unknown request');
    }
  }

  // ----- approvals -----
  settle(id, allowed) {
    const p = this.pending.get(id);
    if (!p) return;
    clearTimeout(p.timer);
    this.pending.delete(id);
    for (const w of p.waiters) w(allowed ? 'yes' : 'no');
  }
  describe(id, p) { return { id, agent: p.agent, secret: p.secret, what: p.what, detail: p.detail }; }

  approved(key, agent, secret) {
    const now = Date.now();
    if ((this.windows.get(JSON.stringify([agent, secret])) || 0) > now) return true;
    if ((this.once.get(key) || 0) > now) { this.once.delete(key); return true; }
    return false;
  }

  async waitForOwner({ key, agent, secret, what, detail, waitMs, gone }) {
    let entry = [...this.pending].find(([, p]) => p.key === key);
    if (!entry) {
      if (what.length > 2000) fail('denied', 'the address or command is too long to show to the owner');
      const no = this.refusals.get(agent);
      if (no && no.until <= Date.now()) this.refusals.delete(agent);
      else if (no && no.count >= MAX_REFUSALS) fail('denied', `the owner refused ${no.count} requests in a row. Do not ask again now; tell the user what you need`);
      if ([...this.pending.values()].filter((p) => p.agent === agent).length >= 10) fail('denied', 'too many requests are already waiting for approval');
      const id = crypto.randomBytes(4).toString('hex');
      const p = { key, agent, secret, what, detail, waiters: new Set() };
      p.timer = setTimeout(() => this.settle(id, false), APPROVAL_TTL);
      p.timer.unref();
      this.pending.set(id, p);
      entry = [id, p];
      this.audit({ event: 'approval asked', agent, secret, what });
      for (const send of this.watchers) send({ event: 'pending', ...this.describe(id, p) });
    }
    const [, p] = entry;
    const answer = await new Promise((resolve) => {
      let timer = null;
      const later = () => { clearTimeout(timer); resolve('later'); };
      timer = setTimeout(later, waitMs);
      p.waiters.add((a) => { clearTimeout(timer); resolve(a); });
      gone.then(later); // the agent hung up: do not act for it, keep the approval for its next try
    });
    if (answer === 'no') fail('denied', 'the owner refused this request, or it expired');
    if (answer === 'later') fail('pending', 'waiting for the owner to approve. Run exactly the same command again to continue');
  }

  // ----- agents -----
  who(token) {
    const h = Buffer.from(sha(String(token || '')));
    const hit = Object.entries(this.data.agents).find(([, a]) => crypto.timingSafeEqual(Buffer.from(a.token), h));
    return hit ? hit[0] : fail('auth', 'unknown agent token');
  }
  access(agent, name) {
    const g = this.agent(agent) && Object.hasOwn(this.agent(agent).secrets, name) ? this.agent(agent).secrets[name] : null;
    // Same answer for "does not exist" and "not yours".
    if (!g || !this.secret(name)) fail('denied', `no access to a secret called ${core.printable(name)}`);
    if (g.suspended) fail('denied', `access to ${name} is suspended, because a request contained the secret itself. The owner can give access again`);
    if (g.expires && g.expires <= Date.now()) fail('denied', `access to ${name} has expired`);
    if (g.uses !== null && g.uses <= 0) fail('denied', `access to ${name} is used up`);
    return this.secret(name);
  }

  list(agent) {
    return Object.entries(this.agent(agent).secrets).filter(([n]) => this.secret(n)).map(([n, g]) => ({
      ...core.publicView(n, this.secret(n)),
      baseUrl: this.proxyUrl && this.secret(n).origins.length === 1 ? `${this.proxyUrl}/${n}` : undefined, expires: g.expires, usesLeft: g.uses,
      expired: !!(g.suspended || (g.expires && g.expires <= Date.now()) || (g.uses !== null && g.uses <= 0)),
    }));
  }

  // Counts a request until its answer is delivered. Returns the function that ends it.
  begin(agent) {
    const now = Date.now(); let r = this.rates.get(agent);
    if (!r || now - r.from > 60e3) { r = { from: now, count: 0 }; this.rates.set(agent, r); }
    r.count++;
    if (r.count > PER_MINUTE) {
      if (r.count === PER_MINUTE + 1) this.audit({ event: 'too many requests', agent });
      fail('busy', `more than ${PER_MINUTE} requests in a minute, wait a moment`);
    }
    if (this.logBytes === null) this.logBytes = this.oldLogs().reduce((n, l) => n + l.size, 0);
    if (this.logBytes > LOG_TOTAL) fail('error', 'the log is full. The owner has to look at it and run: secretclerk log --clear-old');
    const mine = this.running.get(agent) || 0;
    if (mine >= MAX_RUNNING || [...this.running.values()].reduce((a, b) => a + b, 0) >= MAX_RUNNING_ALL) fail('busy', 'too many requests at the same time');
    this.running.set(agent, mine + 1);
    let ended = false;
    return () => {
      if (ended) return;
      ended = true;
      const n = this.running.get(agent) - 1;
      if (n) this.running.set(agent, n); else this.running.delete(agent);
    };
  }

  // Blanking shows which text is the secret. An agent could send a long list of guesses to a server that repeats
  // them and see which one disappears, so a request that contains the secret is not sent and ends the access.
  stopGuessing(agent, name, s, m) {
    const red = core.makeRedactor(core.sensitiveValues(s, core.fieldsOf(s), m.op));
    const plain = (b) => bytes(b).toString('utf8');
    const sent = m.op === 'http' ? [String(m.url), ...(m.headers || []), plain(m.body)] : m.op === 'run' ? [...m.argv.map(String), plain(m.stdin)] : [];
    if (!sent.some((x) => red.finds(x))) return;
    this.commit((d) => { d.agents[agent].secrets[name].suspended = true; });
    this.forget(([a, n]) => a === agent && n === name);
    this.audit({ event: 'access suspended', agent, secret: name, why: 'a request contained the secret itself' });
    this.access(agent, name);
  }

  // stream is only given by the proxy: { signal, head(status, headers), event(buffer) }
  async use(agent, m, gone, stream = null) {
    const name = String(m.name || '');
    let checked; let what = m.op; let detail = () => '';
    const check = () => {
      const s = this.access(agent, name);
      if (m.op === 'http') {
        const method = String(m.method || 'GET').toUpperCase();
        what = `${method} ${m.url}`;
        const body = bytes(m.body);
        const c = core.checkHttp(s, { method, url: String(m.url), headers: m.headers || [] });
        what = `${method} ${c.url.href}`;
        detail = () => [...(m.headers || []), body.length ? `body (${body.length} bytes): ${body.toString('utf8')}` : ''].filter(Boolean).join('\n');
        if (s.login && !s.headers.length && !this.jars.has(JSON.stringify([agent, name]))) fail('denied', `not logged in yet, run: secretclerk login ${name}`);
        return { s, method, body, ...c };
      }
      if (m.op === 'login') {
        if (!s.login) fail('denied', 'this secret has no login form');
        what = `log in at ${s.origins[0]}${s.login.path}`;
        return { s, method: 'POST' };
      }
      const argv = Array.isArray(m.argv) ? m.argv.map(String) : fail('error', 'no command given');
      what = `run ${JSON.stringify(argv)}`;
      const stdin = Buffer.from(m.stdin || '', 'base64');
      detail = () => (stdin.length ? `input (${stdin.length} bytes): ${stdin.toString('utf8')}` : '');
      core.checkCommand(s, argv);
      return { s, argv, stdin };
    };
    const clean = () => { const s = this.secret(name); return (s ? core.makeRedactor(core.sensitiveValues(s, core.fieldsOf(s), m.op)).text(what) : what).slice(0, 1000); };
    try {
      checked = check();
      this.stopGuessing(agent, name, checked.s, m);
      if (core.needsApproval(checked.s, m.op, checked.method)) {
        const key = JSON.stringify([agent, name, sha(JSON.stringify([m.op, m.method, m.url, m.headers, bytes(m.body).toString('base64'), m.argv, m.stdin]))]);
        if (!this.approved(key, agent, name)) {
          const waitMs = Math.min(Math.max(Number(m.waitMs) || 0, 0), APPROVAL_TTL);
          await this.waitForOwner({ key, agent, secret: name, what, detail: detail(), waitMs, gone });
          checked = check(); // rules may have changed while waiting
          if (!this.approved(key, agent, name)) fail('denied', 'the approval was already used');
        }
      }
      const g = this.agent(agent).secrets[name];
      if (g.uses !== null) this.commit((d) => { d.agents[agent].secrets[name].uses -= 1; });
    } catch (e) {
      if (e.code !== 'pending') this.audit({ event: 'denied', agent, secret: name, what: clean(), why: e.message });
      throw e;
    }
    this.audit({ event: 'used', agent, secret: name, what: clean() }); // a failing log blocks the use

    const { s } = checked;
    const fields = core.fieldsOf(s);
    const jarKey = JSON.stringify([agent, name]);
    const jar = this.jars.get(jarKey) || new Map();
    const oldCookies = [...jar.values()]; // the server may replace them, and still repeat the old ones
    let result;
    try {
      if (m.op === 'run') result = await this.runCommand(checked, s, fields);
      else if (m.op === 'login') result = await this.login(s, fields, jarKey);
      else {
        const headers = { ...checked.headers };
        for (const h of s.headers) { const [k, v] = core.parseHeader(h); headers[k] = core.expand(v, fields); }
        result = await request({ url: checked.url, method: checked.method, headers, body: checked.body, ca: s.ca, jar: s.login ? jar : null, stream: stream && this.blanked(stream, s, fields, jar, oldCookies) });
      }
    } catch (e) {
      const red = core.makeRedactor([...core.sensitiveValues(s, fields, m.op), ...oldCookies, ...jar.values()]);
      const message = red.text(e.message);
      this.audit({ event: 'failed', agent, secret: name, why: message });
      return fail('error', message);
    }
    const red = core.makeRedactor([...core.sensitiveValues(s, fields, m.op), ...oldCookies, ...jar.values(), ...(this.jars.get(jarKey) || new Map()).values()]);
    for (const k of ['body', 'stdout', 'stderr']) if (result[k]) result[k] = red.buffer(Buffer.from(result[k], 'base64')).toString('base64');
    if (result.headers) result.headers = result.headers.map((h) => red.text(h));
    this.audit({ event: 'result', agent, secret: name, status: result.status ?? result.code });
    return result;
  }

  // The same blanking as for whole answers, one event at a time.
  blanked(stream, s, fields, jar, oldCookies) {
    let red = null;
    return {
      signal: stream.signal,
      head: (status, headers) => {
        red = core.makeRedactor([...core.sensitiveValues(s, fields, 'http'), ...oldCookies, ...jar.values()]); // after new cookies came in
        stream.head(status, headers.map((h) => red.text(h)));
      },
      event: (b) => stream.event(red.buffer(b)),
    };
  }

  async runCommand({ argv, stdin }, s, fields) {
    const env = {};
    for (const e of s.env) { const i = e.indexOf('='); env[e.slice(0, i)] = core.expand(e.slice(i + 1), fields); }
    const job = { argv, env, stdin: stdin.toString('base64'), timeoutMs: 120e3 };
    return this.runnerSocket ? callRunner(this.runnerSocket, job) : execute(job);
  }

  async login(s, fields, jarKey) {
    const json = s.login.body.trim().startsWith('{');
    const body = core.expand(s.login.body, fields, json ? (v) => JSON.stringify(v).slice(1, -1) : encodeURIComponent);
    const jar = new Map();
    const r = await request({
      url: new URL(s.login.path, s.origins[0]), method: 'POST', body: Buffer.from(body), ca: s.ca, jar,
      headers: { 'content-type': json ? 'application/json' : 'application/x-www-form-urlencoded' },
    });
    if (r.status >= 400 || !jar.size) fail('error', `login failed: status ${r.status}, ${jar.size} cookies`);
    this.jars.set(jarKey, jar);
    return { status: r.status, headers: r.headers, cookies: jar.size };
  }
}

function callRunner(socket, job) {
  return new Promise((resolve, reject) => {
    const c = net.connect(socket);
    let buf = '';
    c.setEncoding('utf8');
    c.setTimeout(job.timeoutMs + 10e3, () => c.destroy(new Error('the command runner did not answer')));
    c.on('connect', () => c.write(`${JSON.stringify(job)}\n`));
    c.on('data', (d) => { buf += d; });
    c.on('error', reject);
    c.on('close', () => { try { resolve(JSON.parse(buf)); } catch { reject(new Error('the command runner gave no result')); } });
  });
}

// Not content-length: it would give away how long a blanked secret is.
const SHOWN_HEADERS = /^(content-type|location|etag|last-modified|link|retry-after|x-ratelimit-.*|x-request-id|request-id|anthropic-ratelimit-.*|retry-after-ms|x-should-retry)$/;
const QUIET = 30 * 60e3; // how long a proxied request may go without any data
// Events in a text/event-stream end with an empty line. Whole events are passed on, so that a secret is never
// sent in two halves. Holding back only what looks like the start of a secret would show an agent its guess was right.
async function passEvents(res, stream) {
  const end = /\r\n\r\n|\n\n|\r\r/g; // not shared: it remembers its position between the awaits
  let buf = '';
  for await (const d of res) {
    end.lastIndex = Math.max(0, buf.length - 3);
    buf += d.toString('latin1');
    let at = 0;
    while (end.exec(buf)) {
      await stream.event(Buffer.from(buf.slice(at, end.lastIndex), 'latin1'));
      at = end.lastIndex;
    }
    buf = buf.slice(at);
    if (buf.length > LIMIT) throw new Error('one event was larger than 5 MB');
  }
  if (buf) await stream.event(Buffer.from(buf, 'latin1'));
}

function request({ url, method, headers, body, ca, jar, stream }) {
  return new Promise((resolve, reject) => {
    const h = { 'user-agent': 'secretclerk', accept: '*/*', ...headers, 'accept-encoding': 'identity' };
    if (jar && jar.size) h.cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ');
    if (body && body.length) h['content-length'] = body.length;
    const req = (url.protocol === 'https:' ? https : http).request(url, {
      method, headers: h, agent: false, ca: ca || undefined, signal: stream ? stream.signal : AbortSignal.timeout(60e3),
    }, (res) => {
      const chunks = []; let size = 0;
      const enc = res.headers['content-encoding'];
      if (enc && enc !== 'identity') { req.destroy(new Error('the server sent a compressed answer, which cannot be checked for secrets')); return; }
      if (jar) {
        for (const c of res.headers['set-cookie'] || []) {
          const [, k, v] = /^\s*([^=;\s]+)=([^;]*)/.exec(c) || [];
          if (!k) continue;
          if (!v || /;\s*max-age=(0|-\d+)\s*(;|$)/i.test(c)) jar.delete(k); else jar.set(k, v.trim());
        }
      }
      const shown = Object.entries(res.headers).filter(([k]) => SHOWN_HEADERS.test(k)).map(([k, v]) => `${k}: ${v}`);
      if (stream && /^text\/event-stream\b/i.test(res.headers['content-type'] || '')) {
        (async () => {
          stream.head(res.statusCode, shown);
          await passEvents(res, stream);
          resolve({ status: res.statusCode, headers: [], streamed: true });
        })().catch((e) => { req.destroy(); reject(e); });
        return;
      }
      res.on('data', (d) => { size += d.length; if (size > LIMIT) req.destroy(new Error('the answer was larger than 5 MB')); else chunks.push(d); });
      res.on('error', reject);
      res.on('end', () => resolve({
        status: res.statusCode, body: Buffer.concat(chunks).toString('base64'),
        headers: shown,
      }));
    });
    if (stream) req.setTimeout(QUIET, () => req.destroy(new Error('the server sent nothing for 30 minutes')));
    req.on('error', reject);
    req.on('upgrade', (res, socket) => { socket.destroy(); reject(new Error('the server wanted to switch to another protocol')); });
    req.on('close', () => { if (!req.res) reject(new Error('the server closed the connection')); });
    req.end(body && body.length ? body : undefined);
  });
}

// ---------- socket server: one JSON message per line ----------
const LINE = 8e6; const UNREAD_ALL = 64e6; const LINE_TIME = 30e3; const DELIVERY_TIME = 60e3; const MAX_QUEUED = 16;
// role 'agent' is for a socket agents can open: it does not even accept a passphrase.
function serve(vault, { onLock, role = 'both' }) {
  let unread = 0; // of all connections together, so that many half-sent messages cannot fill the memory
  const server = net.createServer((sock) => {
    let parts = []; let size = 0; let queued = 0; let lineTimer = null;
    let admin = false; let watcher = null; let chain = Promise.resolve();
    const gone = new Promise((r) => { sock.once('close', r); });
    const send = (o) => { if (!sock.destroyed) sock.write(`${JSON.stringify(o)}\n`); };
    // Wait until the other side has read its answer; cut it off when it never does.
    const delivered = async () => {
      if (sock.destroyed || sock.writableLength < 65536) return;
      const timer = setTimeout(() => sock.destroy(), DELIVERY_TIME);
      await Promise.race([new Promise((r) => { sock.once('drain', r); }), gone]);
      clearTimeout(timer);
    };
    const clear = () => { unread -= size; size = 0; parts = []; clearTimeout(lineTimer); lineTimer = null; };
    sock.on('error', () => {});
    sock.on('close', () => { clear(); if (watcher) vault.watchers.delete(watcher); });

    const handle = async (m, started) => {
      if (m.op === 'status') return { exists: vault.exists(), unlocked: !!vault.key, waiting: vault.pending.size };
      if (role === 'agent' && !['list', 'http', 'login', 'run'].includes(m.op)) fail('denied', 'agents cannot do this');
      if (m.op === 'lock') { setTimeout(onLock, 50); return {}; }
      if (m.op === 'unlock') { await vault.auth(m.passphrase); admin = true; return {}; }
      if (!vault.key) fail('locked', 'the vault is locked. The owner has to run: secretclerk unlock');
      if (['list', 'http', 'login', 'run'].includes(m.op)) {
        const agent = vault.who(m.token);
        if (m.op === 'list') return vault.list(agent);
        started(vault.begin(agent));
        return vault.use(agent, m, gone);
      }
      if (!admin) fail('auth', 'this needs the passphrase');
      if (m.op === 'watch') {
        if (!watcher) {
          watcher = send; vault.watchers.add(send);
          for (const [id, p] of vault.pending) send({ event: 'pending', ...vault.describe(id, p) });
        }
        return {};
      }
      return vault.admin(m);
    };
    const answer = async (line) => {
      let end = null;
      try {
        const m = JSON.parse(line);
        send({ ok: true, result: await handle(m, (e) => { end = e; }) });
      } catch (e) {
        const known = e instanceof core.VaultError;
        send({ ok: false, code: known ? e.code : 'error', message: known ? e.message : `internal error (${e.code || e.name})` });
      }
      await delivered();
      if (end) end();
    };
    sock.on('data', (d) => {
      let rest = d;
      for (let i = rest.indexOf(10); i >= 0; i = rest.indexOf(10)) {
        const line = Buffer.concat([...parts, rest.subarray(0, i)]).toString('utf8');
        rest = rest.subarray(i + 1); clear();
        queued++;
        chain = chain.then(() => answer(line)).finally(() => { queued--; if (queued < MAX_QUEUED && sock.isPaused()) sock.resume(); });
      }
      if (rest.length) {
        parts.push(rest); size += rest.length; unread += rest.length;
        lineTimer = lineTimer || setTimeout(() => sock.destroy(), LINE_TIME);
        if (size > LINE || unread > UNREAD_ALL) { sock.destroy(); return; }
      }
      if (queued >= MAX_QUEUED) sock.pause();
    });
  });
  if (role === 'agent') server.maxConnections = 200;
  return server;
}

module.exports = { Vault, serve };

// Service mode: systemd passes the two listening sockets, from file descriptor 3 on.
if (require.main === module) {
  process.umask(0o077);
  const vault = new Vault({ dir: process.env.STATE_DIRECTORY, runnerSocket: process.env.SECRETCLERK_RUNNER });
  const names = (process.env.LISTEN_FDNAMES || '').split(':');
  if (!names.includes('owner') || !names.includes('agent')) throw new Error('expected the owner and agent sockets from systemd');
  names.forEach((role, i) => {
    if (role !== 'proxy') { serve(vault, { role, onLock: () => process.exit(0) }).listen({ fd: 3 + i }); return; }
    const proxy = createProxy(vault).listen({ fd: 3 + i }, () => { vault.proxyUrl = `http://127.0.0.1:${proxy.address().port}`; });
  });
}
