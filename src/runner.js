'use strict';
// Runs one allowed command with the secret in its environment.
// Service mode: systemd starts this per command, as its own user, with the connection on stdin/stdout.
const { spawn } = require('node:child_process');

const LIMIT = 5 * 1024 * 1024;

function execute({ argv, env, stdin, timeoutMs }) {
  return new Promise((resolve) => {
    const child = spawn(argv[0], argv.slice(1), {
      cwd: '/', detached: true, stdio: ['pipe', 'pipe', 'pipe'],
      env: { PATH: '/usr/local/bin:/usr/bin:/bin', HOME: '/nonexistent', LANG: 'C.UTF-8', ...env },
    });
    const out = { stdout: [], stderr: [] };
    let size = 0; let note = '';
    const kill = (why) => { note = note || why; try { process.kill(-child.pid, 'SIGKILL'); } catch { /* already gone */ } };
    for (const s of ['stdout', 'stderr']) {
      child[s].on('data', (d) => { size += d.length; if (size > LIMIT) kill('output was larger than 5 MB'); else out[s].push(d); });
    }
    const timer = setTimeout(() => kill('took too long'), timeoutMs);
    const done = (code, signal, err) => {
      clearTimeout(timer);
      resolve({
        code: code ?? 1, signal, note: err || note,
        stdout: Buffer.concat(out.stdout).toString('base64'), stderr: Buffer.concat(out.stderr).toString('base64'),
      });
    };
    child.on('error', (e) => done(127, null, `could not start: ${e.code}`));
    child.on('close', (code, signal) => done(code, signal));
    child.stdin.on('error', () => {});
    child.stdin.end(Buffer.from(stdin || '', 'base64'));
  });
}

if (require.main === module) {
  let buf = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', async (d) => {
    const had = buf.includes('\n');
    buf += d;
    if (had || !buf.includes('\n')) return;
    const res = await execute(JSON.parse(buf.slice(0, buf.indexOf('\n'))));
    process.stdout.write(`${JSON.stringify(res)}\n`, () => process.exit(0));
  });
}
module.exports = { execute };
