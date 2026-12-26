'use strict';
// Local web address for programs that want a base URL and an API key, such as SDKs and OpenCode.
//   base URL: http://127.0.0.1:8377/SECRET-NAME      API key: the agent's secretclerk token
// The real key is added here. Every request goes through the same rules, approvals and log as `secretclerk http`.
const http = require('node:http');
const { once } = require('node:events');
const { AGENT_HEADERS, VaultError } = require('./core');

const BODY_LIMIT = 10 * 1024 * 1024;
const BODIES_ALL = 40e6; // of all requests together, so that large ones cannot fill the memory
const BODIES_AGENT = 20e6;
const APPROVAL_WAIT = 5 * 60e3;
const STATUS = { auth: 401, denied: 403, pending: 503, locked: 503, busy: 429, large: 413, path: 404, error: 502 };
const failAs = (code, message) => { throw new VaultError(code, message); };

// Programs put their API key in different headers.
function tokenOf(headers) {
  const values = [String(headers.authorization || '').replace(/^Bearer\s+/i, ''), headers['x-api-key'], headers['api-key'], headers['x-goog-api-key']];
  return values.find((v) => /^secretclerk_[\w-]{43}$/.test(v || '')) || failAs('auth', 'use the agent\'s secretclerk token as the API key');
}

async function readBody(req, count) {
  const parts = []; let size = 0;
  for await (const d of req) {
    size += d.length;
    if (size > BODY_LIMIT) failAs('large', 'the request is larger than 10 MB');
    count(d.length);
    parts.push(d);
  }
  return Buffer.concat(parts);
}

function createProxy(vault) {
  let held = 0; const heldBy = new Map();

  async function handle(req, res) {
    const token = tokenOf(req.headers);
    if (!vault.key) failAs('locked', 'the vault is locked. The owner has to run: secretclerk unlock');
    const agent = vault.who(token);
    const m = /^\/([a-z0-9][a-z0-9._-]*)(\/.*)$/.exec(req.url) || failAs('path', 'the address must look like /SECRET-NAME/path');
    const end = vault.begin(agent);
    res.once('close', end); // when the answer is delivered or the program hung up
    let secret;
    try {
      secret = vault.access(agent, m[1]);
      if (secret.origins.length !== 1) failAs('denied', 'the proxy works only for secrets with exactly one origin');
    } catch (e) {
      vault.audit({ event: 'denied', agent, secret: m[1].slice(0, 63), what: 'local address', why: e.message });
      throw e;
    }
    const stop = new AbortController();
    const gone = new Promise((r) => { res.once('close', () => { stop.abort(new Error('the program hung up')); r(); }); });
    let mine = 0;
    res.once('close', () => {
      held -= mine;
      const left = (heldBy.get(agent) || 0) - mine;
      if (left > 0) heldBy.set(agent, left); else heldBy.delete(agent);
    });
    const body = await readBody(req, (n) => {
      if (res.destroyed) return;
      if (held + n > BODIES_ALL || (heldBy.get(agent) || 0) + n > BODIES_AGENT) failAs('busy', 'too many large requests at the same time');
      mine += n; held += n; heldBy.set(agent, (heldBy.get(agent) || 0) + n);
    });
    const injected = secret.headers.map((h) => h.split(':')[0].toLowerCase());
    // Other headers are dropped, not refused: programs send many of their own.
    const headers = AGENT_HEADERS.filter((h) => req.headers[h] && !injected.includes(h)).map((h) => `${h}: ${req.headers[h]}`);
    const head = (status, lines) => {
      res.writeHead(status, lines.map((l) => [l.slice(0, l.indexOf(':')), l.slice(l.indexOf(':') + 2)])
        .filter(([k]) => k !== 'content-length' && k !== 'location').flat());
      res.flushHeaders();
    };
    const stream = { signal: stop.signal, head, event: (b) => res.write(b) || once(res, 'drain', { signal: stop.signal }) };
    const r = await vault.use(agent, { op: 'http', name: m[1], method: req.method, url: secret.origins[0] + m[2], headers, body, waitMs: APPROVAL_WAIT }, gone, stream);
    if (!r.streamed) head(r.status, r.headers);
    res.end(r.streamed ? undefined : Buffer.from(r.body, 'base64'));
  }

  const server = http.createServer((req, res) => {
    res.on('error', () => {});
    handle(req, res).catch((e) => {
      if (res.headersSent || res.destroyed) { res.destroy(); return; } // a cut-off answer must not look complete
      const known = e instanceof VaultError;
      // The shape most API clients read their error message from.
      res.writeHead(known ? STATUS[e.code] || 502 : 500, { 'content-type': 'application/json', connection: 'close' });
      res.end(JSON.stringify({ error: { type: 'secretclerk', code: known ? e.code : 'internal', message: `secretclerk: ${known ? e.message : 'internal error'}` } }));
    });
  });
  server.maxConnections = 200;
  return server;
}

module.exports = { createProxy };
