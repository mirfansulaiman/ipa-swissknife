'use strict';
// Decrypts an App Store .ipa on a jailbroken target: install it, spawn it under
// Frida, read the plaintext pages from memory, write them over the encrypted
// ranges of the extracted copy, and repack. The app is only ever killed on the
// target, never uninstalled, so the device keeps whatever profile it holds.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const ipa = require('./ipa');
const macho = require('./macho');
const { run, runOk, cancelled } = require('./exec');
const { AppError } = require('./errors');

const STEPS = ['Inspect download', 'Install on target', 'Connect to Frida', 'Read decrypted code', 'Rebuild .ipa'];
const FRIDA_PORT = 27042;
const LOCAL_PORT = 27142;
const AGENT = path.join(__dirname, 'frida', 'agent.js');
const DUMP = path.join(__dirname, 'frida', 'dump.py');

function isMachO(file) {
  let fd;
  try {
    fd = fs.openSync(file, 'r');
    const b = Buffer.alloc(4);
    if (fs.readSync(fd, b, 0, 4, 0) < 4) return false;
    const be = b.readUInt32BE(0);
    const le = b.readUInt32LE(0);
    return be === 0xcafebabe || be === 0xcafebabf || le === 0xfeedfacf || le === 0xfeedface;
  } catch {
    return false;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

// Every Mach-O under the app that is still encrypted, as paths relative to it.
function stillEncrypted(appPath) {
  const left = [];
  ipa.walk(appPath, (full, entry) => {
    if (!entry.isFile() || entry.isSymbolicLink() || !isMachO(full)) return;
    if (macho.encryptedSlices(full).length) left.push(path.relative(appPath, full));
  });
  return left.sort();
}

// frida-tools installs with its own Python; the module is importable from there.
async function findPython() {
  const which = await run('which', ['frida']);
  const first = which.code === 0 ? fs.readFileSync(which.stdout.trim(), 'utf8').split('\n')[0] : '';
  const candidates = [first.startsWith('#!') ? first.slice(2).trim() : '', 'python3'].filter(Boolean);
  for (const py of candidates) {
    const probe = await run(py, ['-I', '-c', 'import frida']);
    if (probe.code === 0) return py;
  }
  throw new AppError('FRIDA_HOST_MISSING', 'Frida is not installed on this Mac', "Run: pip3 install 'frida-tools==17.17.0'. The version must match frida-server on the guest.");
}

// libusbmuxd's iproxy has shipped two incompatible CLIs: older builds take
// "LOCAL_PORT DEVICE_PORT -u UDID" (what frida-ctl assumes); current builds
// take one colon-joined "LOCAL_PORT:DEVICE_PORT -u UDID" and silently accept,
// but do not correctly forward, two bare port numbers. Reading --help decides
// which form this Mac's iproxy wants, so a brew upgrade can't silently break
// the tunnel again. A crashed iproxy (for example a broken libusbmuxd/libplist
// link) must fail here with its own stderr, not three steps later as an
// unrelated-looking "unable to connect"/"connection closed" from Frida.
async function iproxyPortArgs() {
  const help = await run('iproxy', ['--help']);
  const usage = `${help.stdout}\n${help.stderr}`;
  return /LOCAL_PORT:DEVICE_PORT/.test(usage) ? [`${LOCAL_PORT}:${FRIDA_PORT}`] : [String(LOCAL_PORT), String(FRIDA_PORT)];
}

function startForward(udid, portArgs) {
  return new Promise((resolve, reject) => {
    const child = spawn('iproxy', [...portArgs, '-u', udid], { stdio: ['ignore', 'ignore', 'pipe'] });
    let stderr = '';
    let settled = false;
    child.stderr.on('data', (c) => { stderr += c.toString('utf8'); });
    child.on('error', () => {
      if (settled) return;
      settled = true;
      reject(new AppError('IPROXY_MISSING', 'iproxy is not installed', 'Run: brew install libimobiledevice'));
    });
    child.on('exit', (code) => {
      if (settled) return;
      settled = true;
      reject(new AppError('IPROXY_FAILED', 'iproxy could not forward the port', 'A broken libusbmuxd/libplist link is a common cause: run "brew reinstall libusbmuxd" and retry.', stderr.trim() || `exit code ${code}`));
    });
    setTimeout(() => {
      if (settled) return;
      settled = true;
      child.stderr.removeAllListeners('data');
      resolve({ stop: () => child.kill('SIGTERM') });
    }, 800);
  });
}

const defaults = {
  inspectIpa: (p, o) => ipa.inspectIpa(p, o),
  extractIpa: (p, d, o) => ipa.extractIpa(p, d, o),
  repack: (d, o, x) => ipa.repack(d, o, x),
  installApp: (target, file, o) => runOk('xcrun', ['devicectl', 'device', 'install', 'app', '--device', target.id, file], { ...o, timeoutMs: 600000 }),
  forward: async (udid) => startForward(udid, await iproxyPortArgs()),
  python: () => findPython(),
  dump: async (python, bundleId, outDir, o) => {
    const modules = [];
    let fatal = '';
    const res = await run(python, ['-I', DUMP, `127.0.0.1:${LOCAL_PORT}`, bundleId, AGENT, outDir], {
      ...o,
      timeoutMs: 15 * 60 * 1000,
      onLine: (line) => {
        try {
          const m = JSON.parse(line);
          if (m.type === 'module') modules.push(m);
          else if (m.type === 'fatal' || m.type === 'error') fatal = m.message;
        } catch { /* tool noise */ }
      },
    });
    if (res.code !== 0 || fatal) throw new AppError('DUMP_FAILED', 'Could not read the app from the target', 'Check that frida-server runs on the guest (frida-ctl status), the app starts, and it does not block Frida.', fatal || res.stderr.slice(-400));
    return modules;
  },
};

async function decryptIpa(opts, deps = defaults) {
  const {
    ipaPath, outputDir, target, workRoot = os.tmpdir(), signal, onProgress = () => {},
    log = { info() {}, warn() {}, error() {}, tool() {} }, process: proc = process,
  } = opts;
  const total = STEPS.length;
  const step = (i, message) => {
    if (signal && signal.aborted) throw cancelled();
    onProgress({ stepIndex: i, stepCount: total, step: STEPS[i], status: 'running', percent: Math.round((i / total) * 100), message: message || STEPS[i] });
    log.info(`[decrypt ${i + 1}/${total}] ${message || STEPS[i]}`);
  };
  if (proc.platform !== 'darwin') throw new AppError('NOT_MACOS', 'Decrypting needs macOS', 'It uses Xcode device tools and Frida on a Mac.');
  if (!target || target.kind !== 'device' || !target.udid) {
    throw new AppError('NO_TARGET', 'Choose a device', 'Decryption needs a connected jailbroken device or vphone guest, not a simulator.');
  }

  let work;
  let fwd;
  try {
    step(0);
    const insp = await deps.inspectIpa(ipaPath, { workRoot, signal });
    work = fs.mkdtempSync(path.join(workRoot, 'ipa-swissknife-decrypt-'));
    const staging = path.join(work, 'x');
    const appPath = await deps.extractIpa(ipaPath, staging, { signal });
    const before = stillEncrypted(appPath);
    if (!before.length) {
      log.info('Archive is already decrypted; nothing to do.');
      return { outputPath: ipaPath, alreadyDecrypted: true, patched: [], missing: [] };
    }

    step(1, `Install on ${target.label || target.name || target.id}`);
    try {
      await deps.installApp(target, ipaPath, { signal, onLine: (l) => log.tool(l) });
    } catch (e) {
      if (e.cancelled) throw e;
      throw new AppError('DECRYPT_INSTALL_FAILED', 'The target refused the store .ipa', 'A store build carries a licence tied to the Apple ID that downloaded it. The target must accept it (same Apple ID signed in, or an install-bypass tweak such as AppSync).', e.detail || e.message);
    }

    step(2);
    const python = await deps.python();
    fwd = await deps.forward(target.udid);

    step(3, 'Reading decrypted pages from memory');
    const dumpDir = path.join(work, 'dump');
    const modules = await deps.dump(python, insp.bundleId, dumpDir, { signal });
    const patched = [];
    const marker = `/${insp.appDirName}/`;
    for (const m of modules) {
      const at = m.path.indexOf(marker);
      if (at < 0) continue;
      const rel = m.path.slice(at + marker.length);
      const file = path.join(appPath, rel);
      if (!file.startsWith(appPath + path.sep) || !fs.existsSync(file)) continue;
      macho.patchDecrypted(file, { cputype: m.cputype, cpusubtype: m.cpusubtype, cryptoff: m.cryptoff, cryptsize: m.cryptsize, plain: fs.readFileSync(m.file) });
      patched.push(rel);
    }

    step(4);
    const missing = stillEncrypted(appPath);
    const exe = insp.executable || insp.name;
    if (missing.includes(exe) || !patched.length) {
      throw new AppError('STILL_ENCRYPTED', 'The main binary is still encrypted', 'The app did not load on the target, or it exited when it saw Frida or a jailbreak.', missing.join('\n'));
    }
    // The licence data is account-bound and useless once decrypted. Collect first:
    // walk() would descend into a directory removed under it.
    const licence = [];
    ipa.walk(appPath, (full, entry) => { if (entry.isDirectory() && entry.name === 'SC_Info') licence.push(full); });
    licence.forEach((dir) => fs.rmSync(dir, { recursive: true, force: true }));
    fs.mkdirSync(outputDir, { recursive: true });
    // Bundle ID and version come from the archive: keep them to file-name characters.
    const part = (v) => String(v).replace(/[^A-Za-z0-9._-]/g, '_');
    const outputPath = path.join(outputDir, `${part(insp.bundleId)}-${part(insp.version || 'unknown')}-decrypted.ipa`);
    const partial = `${outputPath}.partial`;
    await deps.repack(staging, partial, { signal });
    fs.renameSync(partial, outputPath);
    onProgress({ stepIndex: total - 1, stepCount: total, step: STEPS[total - 1], status: 'done', percent: 100, message: 'Decrypted .ipa written' });
    return { outputPath, alreadyDecrypted: false, patched, missing };
  } finally {
    if (fwd) fwd.stop();
    if (work) fs.rmSync(work, { recursive: true, force: true });
  }
}

module.exports = { STEPS, decryptIpa, stillEncrypted, isMachO };
