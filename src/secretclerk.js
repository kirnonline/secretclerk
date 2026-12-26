#!/usr/bin/env -S -u NODE_OPTIONS -u NODE_EXTRA_CA_CERTS /usr/bin/node
'use strict';
// Node opens a debugger on this signal, which would hand the vault to any program of the same user.
process.on('SIGUSR1', () => {});
// Command line for secretclerk: agent commands, owner commands, and the foreground "serve" mode.
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { parseArgs } = require('node:util');
const { printable } = require('./core');

const HELP = `secretclerk: agents use secrets without seeing them

For agents
  secretclerk list [--json]                      secrets you may use, and what for
  secretclerk http NAME [METHOD] URL [-H 'Accept: x'] [-d BODY | -d @FILE | -d -] [-i]
  secretclerk login NAME                         fill in a login form; then use secretclerk http NAME
  secretclerk run NAME -- /full/path/command ... run an allowed command with the secret in its environment
  secretclerk mcp [--agent NAME]                 the same as built-in tools for AI programs (MCP)
  Exit codes: 0 ok, 1 error, 3 not allowed, 4 waiting for approval (run the same
  command again), 5 locked or not running, 22 the server answered with an error

For the owner (asks for the passphrase)
  secretclerk serve                              run without a service, in this terminal; also shows approvals
  secretclerk unlock | lock | status | passwd
  secretclerk watch                              answer approval requests
  secretclerk add NAME [options]                 asks for the value; options below
  secretclerk edit NAME [options] [--new-value]
  secretclerk rm NAME | reveal NAME
  secretclerk connect claude|codex|gemini|opencode|copilot [--agent NAME]
                                            add secretclerk to that program, with its own access
  secretclerk connect other --agent NAME         show the settings for any other program
  secretclerk agent add NAME | agent rm NAME
  secretclerk grant AGENT NAME [--for 7d] [--uses 20]
  secretclerk revoke AGENT NAME
  secretclerk overview | log [-n 30] [--clear-old]

Options for add and edit (repeat a flag for more than one; edit replaces the whole list)
  --type key|login     login has username, password and optional 2FA secret
  --desc TEXT          shown to agents
  --origin URL         where it may be sent, like https://api.example.com
  --method GET         default GET and HEAD
  --path /v1/items     limit to these paths
  --header 'Authorization: Bearer {{value}}'
  --command '/usr/bin/gh api repos/*'   exact words; * matches inside one word
  --env 'GH_TOKEN={{value}}'            how --command receives it
  --login-path /login --login-body 'user={{username}}&pass={{password}}&code={{totp}}'
  --approve always|writes|never         when to ask you (default always)
  --ca FILE            certificate authority for a private server
  --from-env FILE:KEY  take the value from an env file instead of typing it
  Fields: {{value}}, or {{username}} {{password}} {{totp}} {{basic}}
`;

const EXIT = { denied: 3, pending: 4, locked: 5, down: 5 };
const die = (code, message) => { process.stderr.write(`secretclerk: ${printable(message)}\n`); process.exit(code); };
const SERVICE_SOCKET = '/run/secretclerk/agent.sock';
const OWNER_SOCKET = '/run/secretclerk/owner.sock';
const userSocket = () => path.join(process.env.XDG_RUNTIME_DIR || die(1, 'XDG_RUNTIME_DIR is not set'), 'secretclerk.sock');
const socketPath = () => process.env.SECRETCLERK_SOCKET || (fs.existsSync(SERVICE_SOCKET) ? SERVICE_SOCKET : userSocket());
const configDir = path.join(os.homedir(), '.config', 'secretclerk');

class Client {
  static connect(socket = socketPath()) {
    return new Promise((resolve, reject) => {
      const c = new Client(); c.sock = net.connect(socket); c.replies = []; c.onEvent = () => {};
      let buf = '';
      c.sock.setEncoding('utf8');
      c.sock.on('connect', () => resolve(c));
      c.sock.on('error', () => reject(Object.assign(new Error('secretclerk is not running. The owner has to start it: secretclerk serve, or secretclerk unlock with the service'), { code: 'down' })));
      c.sock.on('data', (d) => {
        buf += d;
        for (let i = buf.indexOf('\n'); i >= 0; i = buf.indexOf('\n')) {
          const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1);
          if (m.event) c.onEvent(m);
          else { const [ok, no] = c.replies.shift(); if (m.ok) ok(m.result); else no(Object.assign(new Error(m.message), { code: m.code })); }
        }
      });
      c.sock.on('close', () => { for (const [, no] of c.replies) no(Object.assign(new Error('secretclerk stopped'), { code: 'down' })); if (c.onClose) c.onClose(); });
    });
  }
  call(op, args = {}) {
    return new Promise((ok, no) => { this.replies.push([ok, no]); this.sock.write(`${JSON.stringify({ ...args, op })}\n`); });
  }
}

// ---------- typing in a terminal ----------
const tty = {
  buf: '', started: false, wake: null,
  start() {
    if (!process.stdin.isTTY) die(1, 'this is for the owner and needs a real terminal');
    if (this.started) return;
    this.started = true;
    process.stdin.setRawMode(true); process.stdin.setEncoding('utf8');
    process.on('exit', () => process.stdin.setRawMode(false));
    process.stdin.on('data', (d) => { this.buf += d; if (this.wake) this.wake(); });
  },
  async ask(question, { hidden = false, fresh = false } = {}) {
    this.start();
    if (fresh) this.buf = ''; // ignore keys pressed before the question was visible
    process.stderr.write(question);
    let line = '';
    for (;;) {
      while (!this.buf) await new Promise((r) => { this.wake = r; });
      const ch = [...this.buf][0]; this.buf = this.buf.slice(ch.length);
      if (ch === '\u0003' || ch === '\u0004') { process.stderr.write('\n'); process.exit(130); }
      if (ch === '\r' || ch === '\n') { process.stderr.write('\n'); return line; }
      if (ch === '\u007f' || ch === '\b') {
        if (line) { line = [...line].slice(0, -1).join(''); if (!hidden) process.stderr.write('\b \b'); }
      } else if (ch >= ' ') { line += ch; if (!hidden) process.stderr.write(ch); }
    }
  },
};
async function askTwice(what) {
  const a = await tty.ask(`${what}: `, { hidden: true });
  if (a !== await tty.ask('Again: ', { hidden: true })) die(1, 'the two do not match');
  return a;
}
async function unlock(c) {
  const st = await c.call('status');
  if (!st.exists) process.stderr.write('New vault. Choose a passphrase of at least 12 characters. There is no way to recover it.\n');
  const passphrase = st.exists ? await tty.ask('Passphrase: ', { hidden: true }) : await askTwice('New passphrase');
  await c.call('unlock', { passphrase });
}
const ownerSocket = () => (fs.existsSync(OWNER_SOCKET) ? OWNER_SOCKET : socketPath());
// With the service installed the passphrase goes only there, whatever SECRETCLERK_SOCKET says.
async function owner() { const c = await Client.connect(ownerSocket()); await unlock(c); return c; }

// ---------- helpers ----------
function duration(s) {
  const m = /^(\d+)(m|h|d)$/.exec(s);
  return m ? Number(m[1]) * { m: 60e3, h: 3600e3, d: 86400e3 }[m[2]] : die(1, `time must look like 30m, 12h or 7d, not ${s}`);
}
function envValue(spec) {
  const i = spec.lastIndexOf(':');
  const [file, key] = [spec.slice(0, i), spec.slice(i + 1)];
  const line = fs.readFileSync(file, 'utf8').split('\n').map((l) => l.replace(/^export\s+/, '')).find((l) => l.startsWith(`${key}=`));
  if (!line) die(1, `${key} is not in ${file}`);
  const v = line.slice(key.length + 1).trim();
  return /^(["']).*\1$/.test(v) ? v.slice(1, -1) : v;
}
function token(exit = true) {
  if (process.env.SECRETCLERK_TOKEN) return process.env.SECRETCLERK_TOKEN;
  const name = process.env.SECRETCLERK_AGENT || 'default';
  const file = process.env.SECRETCLERK_TOKEN_FILE || path.join(configDir, `${path.basename(name)}.token`);
  try { return fs.readFileSync(file, 'utf8').trim(); } catch {
    const message = `no agent token at ${file}. The owner has to run: secretclerk agent add NAME`;
    if (exit) die(3, message);
    throw Object.assign(new Error(message), { code: 'denied' });
  }
}
// The commands each program documents for adding a tool server (checked 2026-12-25).
const PROGRAMS = {
  claude: (c) => ['claude', 'mcp', 'add', '--scope', 'user', 'secretclerk', '--', ...c],
  codex: (c) => ['codex', 'mcp', 'add', 'secretclerk', '--', ...c],
  gemini: (c) => ['gemini', 'mcp', 'add', '--scope', 'user', 'secretclerk', c[0], '--', ...c.slice(1)],
  opencode: (c) => ['opencode', 'mcp', 'add', 'secretclerk', '--global', '--', ...c],
  copilot: (c) => ['copilot', 'mcp', 'add', 'secretclerk', '--', ...c],
};
// When this machine has the separate user for agents, tokens and settings belong there.
function agentUser() {
  if (process.env.SECRETCLERK_USER !== undefined) return process.env.SECRETCLERK_USER;
  return os.userInfo().username !== 'agent' && /^agent:/m.test(fs.readFileSync('/etc/passwd', 'utf8')) ? 'agent' : '';
}
// Runs a command as that user, with its normal PATH, or as you when there is none.
function runAs(user, argv, opts) {
  if (tty.started) process.stdin.setRawMode(false);
  const full = user ? ['sudo', '-n', '-H', '-u', user, '--', 'bash', '-lc', 'cd && exec "$@"', 'sh', ...argv] : argv;
  return require('node:child_process').spawnSync(full[0], full.slice(1), { stdio: 'inherit', ...opts });
}
const selfPath = () => (fs.existsSync('/usr/local/bin/secretclerk') ? '/usr/local/bin/secretclerk' : fs.realpathSync(process.argv[1]));
async function addAgent(c, name) {
  const known = (await c.call('overview')).agents.some((a) => a.name === name);
  const { token: t } = await c.call(known ? 'agent-token' : 'agent-add', { name });
  const user = agentUser();
  if (user) {
    // Directly, without that user's shell settings: an agent can change those.
    if (tty.started) process.stdin.setRawMode(false);
    const r = require('node:child_process').spawnSync('sudo', ['-n', '-H', '-u', user, '--', selfPath(), 'save-token', name], { input: t, stdio: ['pipe', 'ignore', 'pipe'] });
    if (r.stderr && r.stderr.length) process.stderr.write(`${printable(r.stderr.toString())}\n`);
    if (r.status !== 0) die(1, `could not save the token for user ${user}`);
    return `Token saved for user ${user}.`;
  }
  return saveToken(name, t);
}
function saveToken(name, t) {
  const file = path.join(configDir, `${name}.token`);
  fs.mkdirSync(configDir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, `${t}\n`, { mode: 0o600 });
  const def = path.join(configDir, 'default.token');
  if (!fs.existsSync(def)) { fs.rmSync(def, { force: true }); fs.symlinkSync(`${name}.token`, def); }
  return `Token saved in ${file}. Agents use it with SECRETCLERK_AGENT=${name}${fs.readlinkSync(def) === `${name}.token` ? ' (this is the default agent)' : ''}.`;
}
const when = (ms) => new Date(ms).toISOString().slice(0, 16).replace('T', ' ');
const limits = (g) => [g.suspended && 'SUSPENDED: a request contained the secret itself', g.expires && `until ${when(g.expires)} UTC`, g.uses != null && `${g.uses} uses left`].filter(Boolean).join(', ') || 'no limit';
const readStdin = () => { const b = []; const buf = Buffer.alloc(65536); for (;;) { const n = fs.readSync(0, buf); if (!n) return Buffer.concat(b); b.push(Buffer.from(buf.subarray(0, n))); } };
const write = (stream, b64) => new Promise((r) => { stream.write(Buffer.from(b64, 'base64'), r); });

function showSecret(s, extra = '') {
  const out = [`${s.name}  (${s.type}${s.totp ? ', 2FA' : ''})${s.desc ? `  ${s.desc}` : ''}`];
  if (s.origins.length) out.push(`  http: ${s.methods.join(' ')} ${s.origins.join(' ')}${s.paths.length ? `  only under ${s.paths.join(' ')}` : ''}`);
  if (s.baseUrl) out.push(`  for programs: base URL ${s.baseUrl}, API key = the agent's secretclerk token`);
  if (s.login) out.push('  log in first: secretclerk login');
  for (const c of s.commands) out.push(`  run: ${c.join(' ')}`);
  out.push(`  asks the owner: ${s.approve}${extra}`);
  return printableLines(out);
}
// Long gaps could push text to where it looks like another line of this program.
const shown = (s) => printable(s).replace(/ {20,}/g, (g) => `[${g.length} spaces]`);
const printableLines = (a) => a.map(printable).join('\n');

const SECRET_OPTIONS = {
  type: { type: 'string' }, desc: { type: 'string' }, approve: { type: 'string' }, ca: { type: 'string' },
  origin: { type: 'string', multiple: true }, method: { type: 'string', multiple: true }, path: { type: 'string', multiple: true },
  header: { type: 'string', multiple: true }, command: { type: 'string', multiple: true }, env: { type: 'string', multiple: true },
  'login-path': { type: 'string' }, 'login-body': { type: 'string' }, 'from-env': { type: 'string' }, 'new-value': { type: 'boolean' },
};
async function secretFrom(v, askValue, type) {
  const s = {};
  for (const [flag, field] of [['desc', 'desc'], ['approve', 'approve'], ['origin', 'origins'], ['method', 'methods'], ['path', 'paths'], ['header', 'headers'], ['command', 'commands'], ['env', 'env']]) {
    if (v[flag] !== undefined) s[field] = v[flag];
  }
  if (v.ca) s.ca = fs.readFileSync(v.ca, 'utf8');
  if (v['login-path'] || v['login-body']) s.login = { path: v['login-path'], body: v['login-body'] };
  const value = v['from-env'] && envValue(v['from-env']);
  if (type === 'login' && (askValue || value)) {
    s.username = await tty.ask('Username: ');
    s.password = value || await tty.ask('Password (hidden): ', { hidden: true });
    s.totp = await tty.ask('2FA secret or otpauth link, empty for none (hidden): ', { hidden: true }) || undefined;
  } else if (askValue || value) s.value = value || await tty.ask('Value (hidden): ', { hidden: true });
  return s;
}

async function watch(c) {
  const queue = []; let wake = null;
  c.onEvent = (e) => { queue.push(e); process.stderr.write('\u0007'); if (wake) wake(); };
  c.onClose = () => { process.stderr.write('\nsecretclerk stopped or was locked.\n'); process.exit(0); };
  tty.start();
  await c.call('watch');
  process.stderr.write('Waiting for approval requests. Ctrl-C stops.\n');
  const stop = (d) => { if (d.includes('\u0003')) process.exit(130); };
  for (;;) {
    process.stdin.on('data', stop);
    while (!queue.length) await new Promise((r) => { wake = r; });
    process.stdin.off('data', stop);
    const r = queue.shift();
    // In the address or command, letters from other alphabets that look like ours are spelled out too.
    const lines = r.detail.split('\n').map(shown);
    const text = lines.join('\n    ');
    process.stderr.write(`\n[${new Date().toTimeString().slice(0, 5)}] ${printable(r.agent)} wants to use ${printable(r.secret)}\n  ${shown(r.what).replace(/[^ -~]/gu, (c) => `\\u{${c.codePointAt(0).toString(16)}}`)}\n`);
    if (r.detail) process.stderr.write(`    ${text.slice(0, 3000)}\n`);
    if (text.length > 3000) process.stderr.write(`  WARNING: ${text.length - 3000} more characters are not shown.\n`);
    // A second request may show up just as you answer the first: ignore keys for a moment.
    await new Promise((done) => { setTimeout(done, 700); });
    const a = (await tty.ask('  y = once, 15m / 1h = anything it may do with this secret for that long, Enter = no: ', { fresh: true })).trim().toLowerCase();
    const allow = a === 'y' || a === 'yes' || /^\d+[mh]$/.test(a);
    try {
      await c.call('decide', { id: r.id, allow, windowMs: allow && /^\d/.test(a) ? duration(a) : 0 });
      process.stderr.write(allow ? '  Allowed.\n' : '  Refused.\n');
    } catch (e) { process.stderr.write(`  ${printable(e.message)}\n`); }
  }
}

async function serveHere() {
  tty.start();
  process.stderr.write('Trial mode: any program running as your user can read this vault from memory. Install the service for real secrets.\n');
  process.umask(0o077);
  const { Vault, serve } = require('./daemon');
  const socket = process.env.SECRETCLERK_SOCKET || userSocket();
  const dir = process.env.SECRETCLERK_DIR || path.join(os.homedir(), '.local', 'share', 'secretclerk');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (await Client.connect(socket).then((c) => { c.sock.destroy(); return true; }, () => false)) die(1, 'secretclerk is already running');
  fs.rmSync(socket, { force: true });
  const server = serve(new Vault({ dir }), { onLock: () => process.exit(0) });
  await new Promise((r) => { server.listen(socket, r); });
  process.on('exit', () => fs.rmSync(socket, { force: true }));
  const c = await Client.connect(socket);
  await unlock(c);
  await watch(c);
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const args = (options = {}) => parseArgs({ args: rest, options, allowPositionals: true });
  const waitMs = Number(process.env.SECRETCLERK_WAIT || 90) * 1000; // below the usual 2 minute limit of agent shells
  const print = (s) => process.stdout.write(`${s}\n`);

  switch (cmd) {
    case undefined: case 'help': case '--help': case '-h': print(HELP); return 0;
    case 'serve': return serveHere();

    case 'list': {
      const { values } = args({ json: { type: 'boolean' } });
      const r = await (await Client.connect()).call('list', { token: token() });
      if (values.json) print(JSON.stringify(r, null, 2));
      else print(r.length ? r.map((s) => showSecret(s, `, ${s.expired ? 'ACCESS ENDED' : limits({ expires: s.expires, uses: s.usesLeft })}`)).join('\n') : 'No secrets for this agent yet.');
      return 0;
    }
    case 'http': {
      const { values: v, positionals: p } = args({ header: { type: 'string', short: 'H', multiple: true }, data: { type: 'string', short: 'd' }, include: { type: 'boolean', short: 'i' } });
      if (p.length < 2 || p.length > 3) die(1, 'usage: secretclerk http NAME [METHOD] URL');
      const d = v.data;
      const body = d === undefined ? Buffer.alloc(0) : d === '-' ? readStdin() : d.startsWith('@') ? fs.readFileSync(d.slice(1)) : Buffer.from(d);
      const method = p.length === 3 ? p[1].toUpperCase() : d === undefined ? 'GET' : 'POST';
      const r = await (await Client.connect()).call('http', { token: token(), name: p[0], method, url: p[p.length - 1], headers: v.header || [], body: body.toString('base64'), waitMs });
      process.stderr.write(`HTTP ${r.status}\n`);
      if (v.include) process.stderr.write(`${printableLines(r.headers)}\n`);
      await write(process.stdout, r.body);
      return r.status >= 400 ? 22 : 0;
    }
    case 'login': {
      const { positionals: [name] } = args();
      const r = await (await Client.connect()).call('login', { token: token(), name, waitMs });
      print(`Form accepted with status ${r.status}. Check that you are really logged in with: secretclerk http ${name} URL`);
      return 0;
    }
    case 'run': {
      if (rest[1] !== '--' || rest.length < 3) die(1, 'usage: secretclerk run NAME -- /full/path/command ...');
      const st = fs.fstatSync(0, { throwIfNoEntry: false });
      const stdin = st && (st.isFile() || st.isFIFO()) ? readStdin() : Buffer.alloc(0);
      const r = await (await Client.connect()).call('run', { token: token(), name: rest[0], argv: rest.slice(2), stdin: stdin.toString('base64'), waitMs });
      await write(process.stdout, r.stdout); await write(process.stderr, r.stderr);
      if (r.note) process.stderr.write(`secretclerk: ${r.note}\n`);
      return r.code;
    }

    case 'status': {
      const s = await (await Client.connect()).call('status');
      print(!s.exists ? 'No vault yet. Create it with: secretclerk unlock' : s.unlocked ? `Unlocked, ${s.waiting} waiting for approval.` : 'Locked.');
      return 0;
    }
    case 'lock': await (await Client.connect(ownerSocket())).call('lock'); print('Locked.'); return 0;
    case 'unlock': await owner(); print('Unlocked.'); return 0;
    case 'passwd': { const c = await owner(); await c.call('passwd', { passphrase: await askTwice('New passphrase') }); print('Changed.'); return 0; }
    case 'watch': return watch(await owner());
    case 'add': case 'edit': {
      const { values: v, positionals: [name] } = args(SECRET_OPTIONS);
      if (!name) die(1, `usage: secretclerk ${cmd} NAME [options]`);
      if (cmd === 'edit' && v.type) die(1, 'the type cannot be changed; remove the secret and add it again');
      const c = await owner();
      let type = v.type || 'key';
      if (cmd === 'edit') type = ((await c.call('overview')).secrets.find((s) => s.name === name) || die(1, `no secret called ${name}`)).type;
      const secret = await secretFrom(v, cmd === 'add' || v['new-value'], type);
      print(showSecret(await c.call('put', { name, create: cmd === 'add', secret: { ...secret, type } })));
      if (cmd === 'add') print(`No agent can use it yet. Give access with: secretclerk grant AGENT ${name}`);
      return 0;
    }
    case 'rm': { const c = await owner(); await c.call('rm', { name: rest[0] }); print('Removed.'); return 0; }
    case 'reveal': {
      if (!process.stdout.isTTY) die(1, 'reveal only prints to a terminal');
      const c = await owner();
      for (const [k, v] of Object.entries(await c.call('reveal', { name: rest[0] }))) print(`${k}: ${printable(v)}`);
      return 0;
    }
    case 'agent': {
      const [action, name] = rest;
      if (!['add', 'rm'].includes(action) || !name) die(1, 'usage: secretclerk agent add NAME | secretclerk agent rm NAME');
      const c = await owner();
      if (action === 'add') { print(await addAgent(c, name)); return 0; }
      await c.call('agent-rm', { name });
      fs.rmSync(path.join(configDir, `${name}.token`), { force: true });
      print('Removed.');
      return 0;
    }
    case 'connect': {
      const { values: v, positionals: [program] } = args({ agent: { type: 'string' } });
      const agent = v.agent || (program === 'other' ? undefined : program);
      if (!program || !agent || (program !== 'other' && !Object.hasOwn(PROGRAMS, program))) die(1, `usage: secretclerk connect ${Object.keys(PROGRAMS).join('|')} [--agent NAME], or secretclerk connect other --agent NAME`);
      print(await addAgent(await owner(), agent));
      const self = [selfPath(), 'mcp', '--agent', agent];
      if (program === 'other') {
        print(JSON.stringify({ mcpServers: { secretclerk: { command: self[0], args: self.slice(1) } } }, null, 2));
        return 0;
      }
      const cmdline = PROGRAMS[program](self);
      process.stderr.write(`Starting ${program}. It never needs your passphrase; do not type it there.\n`);
      const r = runAs(agentUser(), cmdline);
      if (r.error || r.status === 127) die(1, `${program} is not installed here. Once it is, run: ${cmdline.join(' ')}`);
      if (r.status === 0) print(`${program} can now use secretclerk. Give it a secret with: secretclerk grant ${agent} NAME`);
      return r.status ?? 1;
    }
    case 'save-token': { // used by connect, for the separate agent user
      if (!/^[a-z0-9][a-z0-9._-]*$/.test(rest[0] || '')) die(1, 'name missing');
      saveToken(rest[0], readStdin().toString().trim());
      return 0;
    }
    case 'mcp': {
      const { values: v } = args({ agent: { type: 'string' } });
      if (v.agent) process.env.SECRETCLERK_AGENT = v.agent;
      await require('./mcp').serveMcp({
        input: process.stdin, output: process.stdout,
        open: async () => {
          const t = token(false); const c = await Client.connect();
          return { call: (op, a) => c.call(op, { ...a, token: t }), close: () => c.sock.destroy() };
        },
      });
      return 0;
    }
    case 'grant': {
      const { values: v, positionals: [agent, name] } = args({ for: { type: 'string' }, uses: { type: 'string' } });
      const c = await owner();
      print(`${agent} may use ${name}: ${limits(await c.call('grant', { agent, name, forMs: v.for && duration(v.for), uses: v.uses === undefined ? undefined : Number(v.uses) }))}`);
      return 0;
    }
    case 'revoke': { const c = await owner(); await c.call('revoke', { agent: rest[0], name: rest[1] }); print('Access removed.'); return 0; }
    case 'overview': {
      const r = await (await owner()).call('overview');
      print(r.secrets.map((s) => showSecret(s)).join('\n') || 'No secrets.');
      for (const a of r.agents) print(`agent ${a.name}: ${Object.entries(a.secrets).map(([n, g]) => `${n} (${limits(g)})`).join('; ') || 'no access'}`);
      return 0;
    }
    case 'log': {
      const { values: v } = args({ n: { type: 'string', short: 'n' }, 'clear-old': { type: 'boolean' } });
      for (const { time, event, agent, secret, ...more } of await (await owner()).call('log', { count: v.n, clear: !!v['clear-old'] })) {
        print(printable([time.slice(0, 19).replace('T', ' '), event, agent, secret, ...Object.entries(more).filter(([, x]) => x != null).map(([k, x]) => `${k}=${x}`)].filter(Boolean).join('  ')));
      }
      return 0;
    }
    default: return die(1, `unknown command ${cmd}, see secretclerk help`);
  }
}

main().then((code) => process.exit(code), (e) => die(EXIT[e.code] || 1, e.message));
