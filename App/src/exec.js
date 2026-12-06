'use strict';
const { spawn } = require('node:child_process');
const { fail } = require('./errors');

// Runs an executable with an argument array (never a shell). stdout and stderr
// are drained concurrently. `signal` (AbortSignal) kills the child on abort.
// `maxStdoutBytes` kills it once stdout passes the cap and marks the result
// `truncated`, so a tool fed hostile input cannot fill memory.
function run(cmd, args, opts = {}) {
  const { cwd, input, onLine, signal, timeoutMs, env, maxStdoutBytes } = opts;
  return new Promise((resolve, reject) => {
    if (signal && signal.aborted) return reject(cancelled());
    let child;
    try {
      child = spawn(cmd, args, { cwd, env: env || process.env, stdio: ['pipe', 'pipe', 'pipe'] });
    } catch (err) {
      return reject(err);
    }
    const out = [];
    const err = [];
    let timer;
    let aborted = false;
    let timedOut = false;
    let truncated = false;
    let outBytes = 0;

    const onAbort = () => { aborted = true; child.kill('SIGTERM'); };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    if (timeoutMs) timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, timeoutMs);

    const lineBuffer = { o: '', e: '' };
    function feed(key, chunk, sink) {
      sink.push(chunk);
      if (!onLine) return;
      lineBuffer[key] += chunk.toString('utf8');
      let idx;
      while ((idx = lineBuffer[key].indexOf('\n')) >= 0) {
        const line = lineBuffer[key].slice(0, idx).replace(/\r$/, '');
        lineBuffer[key] = lineBuffer[key].slice(idx + 1);
        if (line) onLine(line, key === 'e' ? 'stderr' : 'stdout');
      }
    }
    child.stdout.on('data', (c) => {
      if (truncated) return;
      if (maxStdoutBytes && outBytes + c.length > maxStdoutBytes) {
        truncated = true;
        child.kill('SIGKILL');
        c = c.subarray(0, maxStdoutBytes - outBytes);
      }
      outBytes += c.length;
      feed('o', c, out);
    });
    child.stderr.on('data', (c) => feed('e', c, err));
    child.on('error', (e) => {
      if (timer) clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
      reject(e);
    });
    child.on('close', (code) => {
      if (timer) clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
      if (onLine) {
        if (lineBuffer.o.trim()) onLine(lineBuffer.o, 'stdout');
        if (lineBuffer.e.trim()) onLine(lineBuffer.e, 'stderr');
      }
      if (aborted) return reject(cancelled());
      const result = {
        code: timedOut ? 124 : code,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
        stdoutBuffer: Buffer.concat(out),
        truncated,
      };
      resolve(result);
    });
    child.stdin.on('error', () => {});
    if (input !== undefined) child.stdin.end(input);
    else child.stdin.end();
  });
}

function cancelled() {
  const e = new Error('Cancelled');
  e.code = 'CANCELLED';
  e.cancelled = true;
  return e;
}

// Like run(), but a non-zero exit becomes an AppError with guidance.
async function runOk(cmd, args, opts) {
  const res = await run(cmd, args, opts);
  if (res.code !== 0) {
    throw fail(`${cmd} ${args.join(' ')}\n${res.stderr || res.stdout}`);
  }
  return res;
}

module.exports = { run, runOk, cancelled };
