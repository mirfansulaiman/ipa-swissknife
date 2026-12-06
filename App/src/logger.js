'use strict';
const fs = require('node:fs');
const path = require('node:path');

// In-memory ring of recent lines (for the UI) plus an optional append-only file.
const MAX_LINES = 5000;

function createLogger({ file, onEntry } = {}) {
  const lines = [];
  let stream = null;
  if (file) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    stream = fs.createWriteStream(file, { flags: 'a' });
    stream.on('error', () => { stream = null; });
  }
  function write(level, message) {
    const entry = { time: new Date().toISOString(), level, message: String(message) };
    lines.push(entry);
    if (lines.length > MAX_LINES) lines.splice(0, lines.length - MAX_LINES);
    if (stream) stream.write(`${entry.time} [${level}] ${entry.message}\n`);
    if (onEntry) onEntry(entry);
  }
  return {
    info: (m) => write('info', m),
    warn: (m) => write('warn', m),
    error: (m) => write('error', m),
    tool: (m) => write('tool', m),
    entries: () => lines.slice(),
    text: () => lines.map((e) => `${e.time} [${e.level}] ${e.message}`).join('\n'),
    // Clears the in-memory ring the Activity view reads, not the append-only
    // file: the on-disk history stays intact for later troubleshooting.
    clear: () => { lines.length = 0; },
    close: () => { if (stream) stream.end(); },
  };
}

// Apple ID e-mails are personal data: logs keep only enough to tell accounts apart.
function maskEmail(value) {
  const m = /^([^\s@]+)@([^\s@]+)$/.exec(String(value ?? ''));
  if (!m) return '***';
  const local = m[1].length > 1 ? `${m[1][0]}***` : '*';
  return `${local}@${m[2]}`;
}

module.exports = { createLogger, maskEmail };
