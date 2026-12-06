'use strict';
const fs = require('node:fs');
const path = require('node:path');
const plist = require('./plist');
const { run, runOk } = require('./exec');
const { AppError, fail } = require('./errors');

const INFO_RE = /^Payload\/([^/]+\.app)\/Info\.plist$/;

function isUnsafeEntry(name) {
  return name.startsWith('/') || name.split('/').includes('..') || name.includes('\0');
}

// Checks the file is a readable, safe iOS app archive without extracting it.
async function validateIpa(file, { signal } = {}) {
  let stat;
  try {
    stat = fs.statSync(file);
  } catch {
    throw new AppError('INVALID_IPA', 'File not found', 'The selected .ipa no longer exists. Choose it again.', file);
  }
  if (!stat.isFile() || stat.size === 0) {
    throw new AppError('CORRUPT_IPA', 'The .ipa file is damaged', 'The file is empty or not a regular file. Export or download it again.', file);
  }
  const fd = fs.openSync(file, 'r');
  const magic = Buffer.alloc(4);
  fs.readSync(fd, magic, 0, 4, 0);
  fs.closeSync(fd);
  if (!(magic[0] === 0x50 && magic[1] === 0x4b)) {
    throw new AppError('CORRUPT_IPA', 'The .ipa file is damaged', 'The file does not look like a zip archive. Export or download it again.', path.basename(file));
  }

  const list = await run('unzip', ['-Z1', file], { signal });
  if (list.code !== 0) throw fail(list.stderr || 'does not look like a zip');
  const names = list.stdout.split('\n').filter(Boolean);
  const bad = names.find(isUnsafeEntry);
  if (bad) {
    throw new AppError('UNSAFE_ARCHIVE', 'Archive contains unsafe paths', 'The archive tries to write outside its folder. It was rejected for your safety.', bad);
  }
  const infoEntry = names.map((n) => INFO_RE.exec(n)).find(Boolean);
  if (!infoEntry) {
    throw new AppError('INVALID_IPA', 'Not a valid iOS app archive', 'An .ipa must contain Payload/<Name>.app. Check that you selected the exported .ipa, not a different zip.', `${names.length} entries, no Payload/*.app/Info.plist`);
  }

  const test = await run('unzip', ['-tqq', file], { signal });
  if (test.code !== 0) throw fail(`${test.stderr}\n${test.stdout}` || 'bad zipfile');
  return { entries: names, appDirName: infoEntry[1], size: stat.size };
}

async function plistFromBuffer(buf) {
  let xml;
  try {
    const res = await run('plutil', ['-convert', 'xml1', '-o', '-', '-'], { input: buf });
    xml = res.code === 0 ? res.stdout : buf.toString('utf8');
  } catch {
    xml = buf.toString('utf8');
  }
  return plist.parse(xml);
}

async function binaryFacts(file) {
  const facts = { platform: null, minOS: null, archs: [] };
  try {
    const v = await run('vtool', ['-show-build', file]);
    if (v.code === 0) {
      facts.platform = (/platform\s+(\S+)/.exec(v.stdout) || [])[1] || null;
      facts.minOS = (/minos\s+(\S+)/.exec(v.stdout) || [])[1] || null;
    }
    const l = await run('lipo', ['-archs', file]);
    if (l.code === 0) facts.archs = l.stdout.trim().split(/\s+/).filter(Boolean);
  } catch {
    // vtool and lipo are macOS tools; their absence leaves the facts unknown.
  }
  return facts;
}

// Info.plist comes from an untrusted archive. CFBundleExecutable must be a plain
// file name inside the bundle, or callers would read and run tools on any path.
function plainFileName(value) {
  return typeof value === 'string' && value && value !== '.' && value !== '..' && !/[/\0]/.test(value) ? value : '';
}

function infoSummary(info) {
  return {
    bundleId: info.CFBundleIdentifier || '',
    name: info.CFBundleDisplayName || info.CFBundleName || '',
    version: info.CFBundleShortVersionString || '',
    build: info.CFBundleVersion || '',
    executable: plainFileName(info.CFBundleExecutable),
    minOS: info.MinimumOSVersion || '',
  };
}

// Reads app facts straight from the archive, extracting only two small members.
async function inspectIpa(file, { workRoot, signal } = {}) {
  const v = await validateIpa(file, { signal });
  const entryBase = `Payload/${v.appDirName}`;
  const infoRes = await runOk('unzip', ['-p', file, `${entryBase}/Info.plist`], { signal });
  const info = infoSummary(await plistFromBuffer(infoRes.stdoutBuffer));
  const pluginPrefix = `${entryBase}/PlugIns/`;
  const extensions = [...new Set(
    v.entries
      .filter((n) => n.startsWith(pluginPrefix))
      .map((n) => n.slice(pluginPrefix.length).split('/')[0])
      .filter((n) => n.endsWith('.appex')),
  )];
  const hasWatch = v.entries.some((n) => n.startsWith(`${entryBase}/Watch/`));
  const hasProfile = v.entries.includes(`${entryBase}/embedded.mobileprovision`);

  let facts = { platform: null, minOS: null, archs: [] };
  if (info.executable && workRoot) {
    const tmp = fs.mkdtempSync(path.join(workRoot, 'ipa-inspect-'));
    try {
      const exe = path.join(tmp, 'exe');
      const bin = await run('unzip', ['-p', file, `${entryBase}/${info.executable}`], { signal });
      fs.writeFileSync(exe, bin.stdoutBuffer);
      facts = await binaryFacts(exe);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
  return {
    ...info,
    minOS: facts.minOS || info.minOS,
    platform: facts.platform,
    archs: facts.archs,
    extensions,
    hasWatch,
    hasEmbeddedProfile: hasProfile,
    sizeBytes: v.size,
    appDirName: v.appDirName,
  };
}

function walk(dir, visit) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    visit(full, entry);
    if (entry.isDirectory()) walk(full, visit);
  }
}

// Extracts into an empty directory and refuses symlinks that point outside it.
async function extractIpa(file, dest, { signal, onLine } = {}) {
  fs.mkdirSync(dest, { recursive: true });
  await runOk('unzip', ['-q', '-o', file, '-d', dest], { signal, onLine });
  const root = fs.realpathSync(dest);
  walk(dest, (full, entry) => {
    if (!entry.isSymbolicLink()) return;
    const target = fs.realpathSync(full);
    if (target !== root && !target.startsWith(root + path.sep)) {
      throw new AppError('UNSAFE_ARCHIVE', 'Archive contains unsafe paths', 'A link inside the archive points outside its folder. It was rejected for your safety.', path.relative(dest, full));
    }
  });
  const payload = path.join(dest, 'Payload');
  const app = fs.existsSync(payload) ? fs.readdirSync(payload).find((n) => n.endsWith('.app')) : null;
  if (!app) throw new AppError('INVALID_IPA', 'Not a valid iOS app archive', 'No Payload/<Name>.app was found after extraction.');
  return path.join(payload, app);
}

async function readInfoPlist(appPath) {
  return plistFromBuffer(fs.readFileSync(path.join(appPath, 'Info.plist')));
}

async function inspectApp(appPath) {
  const info = await readInfoPlist(appPath);
  const summary = infoSummary(info);
  const facts = summary.executable ? await binaryFacts(path.join(appPath, summary.executable)) : { platform: null, minOS: null, archs: [] };
  const extensions = [];
  const plugins = path.join(appPath, 'PlugIns');
  if (fs.existsSync(plugins)) {
    for (const name of fs.readdirSync(plugins).filter((n) => n.endsWith('.appex'))) {
      const ext = infoSummary(await readInfoPlist(path.join(plugins, name)));
      extensions.push({ dir: name, bundleId: ext.bundleId });
    }
  }
  return {
    ...summary,
    minOS: facts.minOS || summary.minOS,
    platform: facts.platform,
    archs: facts.archs,
    extensions,
    hasWatch: fs.existsSync(path.join(appPath, 'Watch')),
  };
}

// The profile a signed .ipa carries decides which devices accept it. Null when unsigned.
async function embeddedProfile(file, appDirName, { workRoot = require('node:os').tmpdir(), signal } = {}) {
  const { readProfile } = require('./profiles');
  const entry = `Payload/${appDirName}/embedded.mobileprovision`;
  const listed = await run('unzip', ['-Z1', file], { signal });
  if (!listed.stdout.split('\n').includes(entry)) return null;
  const tmp = fs.mkdtempSync(path.join(workRoot, 'ipa-profile-'));
  try {
    const out = path.join(tmp, 'embedded.mobileprovision');
    const res = await runOk('unzip', ['-p', file, entry], { signal });
    fs.writeFileSync(out, res.stdoutBuffer);
    return await readProfile(out, Date.now());
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

async function repack(srcDir, outFile, { signal } = {}) {
  fs.rmSync(outFile, { force: true });
  await runOk('zip', ['-qry', outFile, '.'], { cwd: srcDir, signal });
}

module.exports = { validateIpa, inspectIpa, extractIpa, inspectApp, readInfoPlist, plistFromBuffer, embeddedProfile, repack, walk, isUnsafeEntry };
