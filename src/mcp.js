'use strict';
// MCP server on stdin/stdout, so that Claude Code, Codex, Gemini CLI, OpenCode and others get secretclerk as built-in tools.
// Speaks the 2026-07-28 protocol (no handshake) and the older ones with "initialize".
const MODERN = ['2026-07-28'];
const LEGACY = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const INFO = { name: 'secretclerk', version: '1.0.0' };
const META = 'io.modelcontextprotocol/';
const TEXT_LIMIT = 100e3;
// Some tools give up on a call after 30 seconds, so ask the agent to repeat instead of waiting longer.
const WAIT_MS = 20e3;

const INSTRUCTIONS = `secretclerk uses API keys, tokens and website logins for you without showing them. Whenever a task needs a credential, call secretclerk_list first, then use the secret by name. "[hidden by secretclerk]" is a blanked secret: leave it, never try to recover it. Never ask the user to paste a secret in chat. If secretclerk refuses, report that and do not look for the secret elsewhere.`;

const text = (description) => ({ type: 'string', description });
const tool = (name, description, properties, required, hints) => ({
  name, description, inputSchema: { type: 'object', properties, required, additionalProperties: false }, annotations: hints,
});
const TOOLS = [
  tool('secretclerk_list', 'List the secrets you may use (names and rules, never values): where each may be sent, which commands it allows, and whether the owner must approve.', {}, [], { readOnlyHint: true, openWorldHint: false }),
  tool('secretclerk_http', 'Send a web request with a secret added by secretclerk. The key or session cookie is filled in for you; do not add one. Redirects are not followed.', {
    name: text('Secret name from secretclerk_list'), url: text('Full URL, at an address allowed for this secret'),
    method: { type: 'string', enum: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'], description: 'Default GET' },
    body: text('Request body'), content_type: text('Content type of the body, for example application/json'), accept: text('Accept header'),
  }, ['name', 'url'], { readOnlyHint: false, openWorldHint: true }),
  tool('secretclerk_login', 'Log in to a website with a stored login. secretclerk fills in the form and keeps the session; afterwards use secretclerk_http with the same name.', { name: text('Secret name from secretclerk_list') }, ['name'], { readOnlyHint: false, openWorldHint: true }),
  tool('secretclerk_run', 'Run one of the commands listed for a secret, with the secret in its environment. Only commands shown by secretclerk_list work, there is no shell.', {
    name: text('Secret name from secretclerk_list'), argv: { type: 'array', items: { type: 'string' }, minItems: 1, description: 'Full program path, then each argument separately' }, stdin: text('Input for the command'),
  }, ['name', 'argv'], { readOnlyHint: false, openWorldHint: true }),
];

const NEXT = {
  denied: 'Not allowed. Tell the user; do not try to get the secret another way.',
  pending: 'Tell the user this waits for their approval in "secretclerk watch". Then call the tool again with exactly the same arguments.',
  locked: 'Ask the user to run "secretclerk unlock" in their own terminal.',
  down: 'Ask the user to start secretclerk in their own terminal.',
};

function readable(b64) {
  const buf = Buffer.from(b64 || '', 'base64');
  const s = buf.toString('utf8');
  if (s.includes('\u0000') || s.includes('\ufffd')) return `[binary data, ${buf.length} bytes, not shown]`;
  return s.length > TEXT_LIMIT ? `${s.slice(0, TEXT_LIMIT)}\n[cut off: ${s.length - TEXT_LIMIT} more characters. Ask for less, for example with a filter or page]` : s;
}
const need = (v, what) => { if (typeof v !== 'string' || !v) throw new Error(`${what} is missing`); return v; };

async function callTool(name, a, vault) {
  const b64 = (s) => Buffer.from(String(s ?? '')).toString('base64');
  if (name === 'secretclerk_list') return { text: JSON.stringify(await vault('list', {}), null, 1) };
  const base = { name: need(a.name, 'name'), waitMs: WAIT_MS };
  if (name === 'secretclerk_http') {
    const headers = [a.content_type && `Content-Type: ${a.content_type}`, a.accept && `Accept: ${a.accept}`].filter(Boolean);
    const r = await vault('http', { ...base, url: need(a.url, 'url'), method: a.method || 'GET', headers, body: b64(a.body) });
    return { text: `HTTP ${r.status}\n${r.headers.join('\n')}\n\n${readable(r.body)}`, isError: r.status >= 400 };
  }
  if (name === 'secretclerk_login') {
    const r = await vault('login', base);
    return { text: `Form accepted with status ${r.status}. Check with secretclerk_http that you are really logged in.` };
  }
  if (!Array.isArray(a.argv)) throw new Error('argv must be a list');
  const r = await vault('run', { ...base, argv: a.argv, stdin: b64(a.stdin) });
  return { text: [`exit code ${r.code}${r.note ? ` (${r.note})` : ''}`, readable(r.stdout), r.stderr && `stderr:\n${readable(r.stderr)}`].filter(Boolean).join('\n'), isError: r.code !== 0 };
}

// open() gives { call(op, args), close() }: one connection per request, so a cancelled request really stops.
function serveMcp({ input, output, open }) {
  const running = new Map();
  const send = (o) => output.write(`${JSON.stringify({ jsonrpc: '2.0', ...o })}\n`);

  async function handle(m) {
    const p = m.params || {}; const meta = p._meta || {}; const version = meta[`${META}protocolVersion`];
    const modern = version !== undefined;
    const reply = (result) => send({ id: m.id, result: modern ? { resultType: 'complete', ...result, _meta: { [`${META}serverInfo`]: INFO } } : result });
    const error = (code, message, data) => send({ id: m.id, error: { code, message, data } });
    const cache = modern ? { ttlMs: 3600e3, cacheScope: 'public' } : {};

    if (modern && !MODERN.includes(version)) return error(-32022, 'Unsupported protocol version', { supported: [...MODERN, ...LEGACY], requested: version });
    if (modern && typeof meta[`${META}clientCapabilities`] !== 'object') return error(-32602, `${META}clientCapabilities is missing`);
    switch (m.method) {
      case 'server/discover':
        if (!modern) return error(-32602, `${META}protocolVersion is missing`);
        return reply({ supportedVersions: MODERN, capabilities: { tools: {} }, instructions: INSTRUCTIONS, ...cache });
      case 'initialize':
        return reply({ protocolVersion: LEGACY.includes(p.protocolVersion) ? p.protocolVersion : LEGACY[0], capabilities: { tools: {} }, serverInfo: INFO, instructions: INSTRUCTIONS });
      case 'ping': return reply({});
      case 'tools/list': return reply({ tools: TOOLS, ...cache });
      case 'tools/call': {
        if (!TOOLS.some((t) => t.name === p.name)) return error(-32602, `Unknown tool: ${p.name}`);
        const job = { cancelled: false, conn: null };
        running.set(m.id, job);
        let r;
        try {
          r = await callTool(p.name, p.arguments || {}, async (op, args) => {
            job.conn = await open();
            if (job.cancelled) throw new Error('cancelled');
            return job.conn.call(op, args);
          });
        } catch (e) { r = { text: [e.message, NEXT[e.code]].filter(Boolean).join('\n'), isError: true }; }
        running.delete(m.id);
        if (job.conn) job.conn.close();
        if (job.cancelled) return undefined;
        return reply({ content: [{ type: 'text', text: r.text }], isError: !!r.isError });
      }
      default: return error(-32601, `Method not found: ${m.method}`);
    }
  }

  let buf = '';
  input.setEncoding('utf8');
  input.on('data', (d) => {
    buf += d;
    for (let i = buf.indexOf('\n'); i >= 0; i = buf.indexOf('\n')) {
      const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
      if (!line) continue;
      let m; try { m = JSON.parse(line); } catch { send({ id: null, error: { code: -32700, message: 'Parse error' } }); continue; }
      if (!m || typeof m !== 'object' || typeof m.method !== 'string') {
        if (m && m.id !== undefined && (m.result || m.error)) continue;
        send({ id: null, error: { code: -32600, message: 'Invalid Request' } }); continue;
      }
      if (m.id === undefined || m.id === null) {
        const job = m.method === 'notifications/cancelled' && running.get(m.params && m.params.requestId);
        if (job) { job.cancelled = true; if (job.conn) job.conn.close(); }
        continue;
      }
      handle(m).catch((e) => send({ id: m.id, error: { code: -32603, message: `Internal error (${e.name})` } }));
    }
  });
  return new Promise((resolve) => { input.on('end', resolve); });
}

module.exports = { serveMcp, TOOLS };
