'use strict';
// IPA Explorer: browse, preview, and lightly edit the contents of an .ipa
// already extracted to a work folder, then repackage it. Reuses ipa.js's
// extract/repack/walk/isUnsafeEntry rather than duplicating archive logic.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const ipa = require('./ipa');
const plist = require('./plist');
const { run } = require('./exec');
const { AppError } = require('./errors');

const RESOURCE_EXT = new Set([
  'png', 'jpg', 'jpeg', 'gif', 'tiff', 'heic', 'svg', 'pdf',
  'strings', 'stringsdict', 'storyboardc', 'nib', 'xib', 'plist', 'json', 'car',
  'ttf', 'otf', 'mp3', 'mp4', 'm4a', 'caf', 'html', 'htm', 'css', 'js', 'lproj',
]);
const TEXT_EXT = new Set([
  'txt', 'md', 'markdown', 'json', 'strings', 'xml', 'html', 'htm', 'css', 'js',
  'h', 'm', 'mm', 'swift', 'c', 'cpp', 'cc', 'log', 'yml', 'yaml', 'plist', 'entitlements',
]);
const MAX_PREVIEW_BYTES = 2 * 1024 * 1024;
const MAX_SQLITE_TABLES = 50;
const MAX_SQLITE_ROWS = 50;
// Databases come from untrusted archives. Read-only, safe mode (no writefile,
// load_extension or shell commands) and an untrusted schema, so a crafted view
// or trigger cannot act on this Mac; the timeout stops a query that never ends.
const SQLITE_ARGS = ['-safe', '-readonly', '-cmd', 'PRAGMA trusted_schema=OFF', '-json'];
const SQLITE_TIMEOUT_MS = 10000;
// Per-query output cap and per-cell length: a table of huge cells is shown
// shortened rather than loaded whole.
const SQLITE_MAX_OUTPUT = 1024 * 1024;
const SQLITE_MAX_CELL = 1000;

function categoryOf(relPath) {
  const parts = relPath.split('/');
  if (parts.some((p) => p.endsWith('.framework') || p.endsWith('.appex')) || parts.includes('Frameworks')) return 'lib';
  const ext = path.extname(relPath).slice(1).toLowerCase();
  if (ext === 'dylib' || ext === 'a') return 'lib';
  if (RESOURCE_EXT.has(ext)) return 'resource';
  return 'other';
}

function safeJoin(root, rel) {
  if (!rel || typeof rel !== 'string' || ipa.isUnsafeEntry(rel)) {
    throw new AppError('UNSAFE_PATH', 'Not a valid path', 'That path is not inside the opened .ipa.', String(rel));
  }
  return path.join(root, rel);
}

function looksLikeText(buf) {
  const sample = buf.subarray(0, 512);
  if (sample.length === 0) return true;
  let printable = 0;
  for (const b of sample) {
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127)) printable += 1;
  }
  return printable / sample.length > 0.9;
}

function tooLarge(rel, size) {
  return new AppError(
    'FILE_TOO_LARGE',
    'File too large to preview',
    `Files over ${(MAX_PREVIEW_BYTES / 1e6).toFixed(0)} MB are not opened in the viewer.`,
    `${rel} (${(size / 1e6).toFixed(1)} MB)`,
  );
}

// Extracts the .ipa into a fresh work folder and returns its root (the
// folder whose only child is Payload/, same shape ipa.repack() expects back).
async function open(ipaPath, { workRoot = os.tmpdir(), signal } = {}) {
  await ipa.validateIpa(ipaPath, { signal });
  const work = fs.mkdtempSync(path.join(workRoot, 'ipa-explorer-'));
  const root = path.join(work, 'x');
  await ipa.extractIpa(ipaPath, root, { signal });
  return root;
}

function close(root) {
  if (!root) return;
  fs.rmSync(path.dirname(root), { recursive: true, force: true });
}

// A flat, sorted list (not a nested tree): the renderer groups it by path
// depth itself, which is simpler than mirroring a tree shape over IPC.
function listTree(root) {
  const entries = [];
  const counts = { lib: 0, resource: 0, other: 0, total: 0 };
  ipa.walk(root, (full, dirent) => {
    const rel = path.relative(root, full);
    if (dirent.isDirectory()) {
      entries.push({ path: rel, type: 'dir' });
      return;
    }
    const size = fs.statSync(full).size;
    const category = categoryOf(rel);
    counts[category] += 1;
    counts.total += 1;
    entries.push({ path: rel, type: 'file', size, category });
  });
  entries.sort((a, b) => a.path.localeCompare(b.path));
  return { entries, counts };
}

async function readSqliteTables(file) {
  const sql = (query) => run('sqlite3', [...SQLITE_ARGS, file, query], { timeoutMs: SQLITE_TIMEOUT_MS, maxStdoutBytes: SQLITE_MAX_OUTPUT });
  const json = (res) => { try { return JSON.parse(res.stdout || '[]'); } catch { return []; } };
  // Real tables only: selecting from a view runs SQL the database's author wrote.
  const list = await sql("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name");
  if (list.code !== 0) {
    throw new AppError('SQLITE_READ_FAILED', 'Could not read database', 'sqlite3 could not open this file.', list.stderr.trim());
  }
  const names = json(list).map((r) => r.name).filter((n) => typeof n === 'string' && n);
  const tables = [];
  for (const name of names.slice(0, MAX_SQLITE_TABLES)) {
    const quoted = `"${name.replace(/"/g, '""')}"`;
    const columns = json(await sql(`PRAGMA table_info(${quoted})`)).map((c) => ({ name: c.name, type: c.type }));
    const cells = columns.map(({ name: col }) => {
      const c = `"${String(col).replace(/"/g, '""')}"`;
      return `CASE typeof(${c}) WHEN 'blob' THEN '<blob ' || length(${c}) || ' bytes>' `
        + `WHEN 'text' THEN CASE WHEN length(${c}) > ${SQLITE_MAX_CELL} THEN substr(${c}, 1, ${SQLITE_MAX_CELL}) || '…' ELSE ${c} END `
        + `ELSE ${c} END AS ${c}`;
    });
    const res = cells.length ? await sql(`SELECT ${cells.join(', ')} FROM ${quoted} LIMIT ${MAX_SQLITE_ROWS}`) : { stdout: '[]', truncated: false };
    const rows = res.truncated ? [] : json(res);
    tables.push({ name, columns, rows, truncated: res.truncated || rows.length >= MAX_SQLITE_ROWS });
  }
  return { tables, truncated: names.length > MAX_SQLITE_TABLES };
}

// Detects type from content (SQLite's magic header, a bplist header) before
// falling back to the extension, since a .db file is sometimes SQLite and
// sometimes not, and an extensionless file can still be a plist.
async function read(root, rel) {
  const full = safeJoin(root, rel);
  const stat = fs.statSync(full);
  if (!stat.isFile()) throw new AppError('NOT_A_FILE', 'Not a file', 'Choose a file, not a folder.', rel);

  // Only the first 512 bytes are read to decide the type; a file is read whole
  // only after its size is checked.
  const head = Buffer.alloc(512);
  const fd = fs.openSync(full, 'r');
  const headLen = fs.readSync(fd, head, 0, head.length, 0);
  fs.closeSync(fd);
  const read16 = Math.min(headLen, 16);
  if (read16 >= 15 && head.subarray(0, 15).toString('latin1') === 'SQLite format 3') {
    const { tables, truncated } = await readSqliteTables(full);
    return { kind: 'sqlite', size: stat.size, tables, truncated };
  }

  const ext = path.extname(rel).slice(1).toLowerCase();
  const isPlistExt = ext === 'plist';
  const isBinaryPlist = read16 >= 6 && head.subarray(0, 6).toString('latin1') === 'bplist';
  if (isPlistExt || isBinaryPlist) {
    if (stat.size > MAX_PREVIEW_BYTES) throw tooLarge(rel, stat.size);
    const buf = fs.readFileSync(full);
    const data = await ipa.plistFromBuffer(buf);
    return { kind: 'plist', format: isBinaryPlist ? 'binary' : 'xml', data };
  }

  if (TEXT_EXT.has(ext) || looksLikeText(head.subarray(0, headLen))) {
    if (stat.size > MAX_PREVIEW_BYTES) throw tooLarge(rel, stat.size);
    const text = fs.readFileSync(full, 'utf8');
    return { kind: ext === 'json' ? 'json' : 'text', text };
  }
  return { kind: 'binary', size: stat.size };
}

// Writes editor content back. A plist is edited as pretty-printed JSON in
// the UI, so it is parsed and rebuilt here; a binary-plist original is kept
// binary (plutil round-trips it), everything else is written as plain text.
async function write(root, rel, content) {
  const full = safeJoin(root, rel);
  const ext = path.extname(rel).slice(1).toLowerCase();

  if (ext === 'plist') {
    let value;
    try {
      value = JSON.parse(content);
    } catch (e) {
      throw new AppError('INVALID_PLIST', 'Not valid JSON', 'The plist editor holds JSON; fix the syntax error before saving.', e.message);
    }
    const xml = plist.build(value);
    let wasBinary = false;
    try { wasBinary = fs.readFileSync(full).subarray(0, 6).toString('latin1') === 'bplist'; } catch { /* new file: keep it xml */ }
    if (wasBinary) {
      const res = await run('plutil', ['-convert', 'binary1', '-o', full, '-'], { input: Buffer.from(xml, 'utf8') });
      if (res.code !== 0) {
        throw new AppError('WRITE_FAILED', 'Could not save', 'plutil could not convert this content back to a binary plist.', res.stderr.trim());
      }
    } else {
      fs.writeFileSync(full, xml);
    }
    return;
  }

  if (ext === 'json') {
    try {
      JSON.parse(content);
    } catch (e) {
      throw new AppError('INVALID_JSON', 'Not valid JSON', 'Fix the syntax error before saving.', e.message);
    }
  }
  fs.writeFileSync(full, content);
}

function deleteEntry(root, rel) {
  fs.rmSync(safeJoin(root, rel), { recursive: true, force: true });
}

function addEntry(root, destDirRel, sourceFilePath) {
  const destDir = safeJoin(root, destDirRel || '.');
  fs.mkdirSync(destDir, { recursive: true });
  const dest = path.join(destDir, path.basename(sourceFilePath));
  fs.copyFileSync(sourceFilePath, dest);
  return path.relative(root, dest);
}

async function repackage(root, outDir, baseName, { signal } = {}) {
  fs.mkdirSync(outDir, { recursive: true });
  const outFile = path.join(outDir, `${baseName}-modified.ipa`);
  await ipa.repack(root, outFile, { signal });
  return outFile;
}

module.exports = { open, close, listTree, read, write, deleteEntry, addEntry, repackage, categoryOf };
