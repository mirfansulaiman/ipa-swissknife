'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const macho = require('../src/macho');
const { decryptIpa, stillEncrypted } = require('../src/decrypt');
const { tmpDir } = require('./helpers');

const ARM64 = 0x0100000c;
const ARM64E = 2;
const CRYPTOFF = 0x4000;
const CRYPTSIZE = 64;

// Thin arm64 Mach-O with one LC_ENCRYPTION_INFO_64 and an "encrypted" range of 0x45.
function thin({ cryptid = 1, subtype = ARM64E } = {}) {
  const buf = Buffer.alloc(CRYPTOFF + CRYPTSIZE, 0x45);
  buf.fill(0, 0, CRYPTOFF);
  buf.writeUInt32LE(0xfeedfacf, 0);
  buf.writeInt32LE(ARM64, 4);
  buf.writeInt32LE(subtype, 8);
  buf.writeUInt32LE(1, 16); // ncmds
  buf.writeUInt32LE(24, 20); // sizeofcmds
  buf.writeUInt32LE(0x2c, 32);
  buf.writeUInt32LE(24, 36);
  buf.writeUInt32LE(CRYPTOFF, 40);
  buf.writeUInt32LE(CRYPTSIZE, 44);
  buf.writeUInt32LE(cryptid, 48);
  return buf;
}

// Fat file: an arm64 slice then an arm64e slice, each a thin Mach-O.
function fat() {
  const a = thin({ subtype: 0 });
  const b = thin({ subtype: ARM64E });
  const off1 = 0x8000;
  const off2 = off1 + 0x8000;
  const buf = Buffer.alloc(off2 + b.length);
  buf.writeUInt32BE(0xcafebabe, 0);
  buf.writeUInt32BE(2, 4);
  [[a, off1, 0], [b, off2, ARM64E]].forEach(([s, off, sub], i) => {
    const at = 8 + i * 20;
    buf.writeInt32BE(ARM64, at);
    buf.writeInt32BE(sub, at + 4);
    buf.writeUInt32BE(off, at + 8);
    buf.writeUInt32BE(s.length, at + 12);
    s.copy(buf, off);
  });
  return { buf, off1, off2 };
}

const plain = Buffer.alloc(CRYPTSIZE, 0x50);

test('macho: a thin binary is patched in place and cryptid cleared', () => {
  const dir = tmpDir('ipaswissknife-macho-');
  const file = path.join(dir, 'bin');
  fs.writeFileSync(file, thin());
  assert.equal(macho.encryptedSlices(file).length, 1);
  macho.patchDecrypted(file, { cputype: ARM64, cpusubtype: ARM64E, cryptoff: CRYPTOFF, cryptsize: CRYPTSIZE, plain });
  const out = fs.readFileSync(file);
  assert.deepEqual(out.subarray(CRYPTOFF), plain);
  assert.equal(out.readUInt32LE(48), 0);
  assert.equal(macho.encryptedSlices(file).length, 0);
});

test('macho: in a fat file only the slice the process runs is patched', () => {
  const dir = tmpDir('ipaswissknife-macho-');
  const file = path.join(dir, 'fatbin');
  const { buf, off1, off2 } = fat();
  fs.writeFileSync(file, buf);
  macho.patchDecrypted(file, { cputype: ARM64, cpusubtype: ARM64E, cryptoff: CRYPTOFF, cryptsize: CRYPTSIZE, plain });
  const out = fs.readFileSync(file);
  assert.deepEqual(out.subarray(off2 + CRYPTOFF, off2 + CRYPTOFF + CRYPTSIZE), plain);
  assert.equal(out.readUInt32LE(off2 + 48), 0, 'arm64e slice cleared');
  assert.equal(out.readUInt32LE(off1 + 48), 1, 'arm64 slice untouched');
  assert.equal(out[off1 + CRYPTOFF], 0x45, 'arm64 bytes untouched');
});

test('macho: a dump of the wrong size or range is refused and nothing is written', () => {
  const dir = tmpDir('ipaswissknife-macho-');
  const file = path.join(dir, 'bin');
  fs.writeFileSync(file, thin());
  const base = { cputype: ARM64, cpusubtype: ARM64E, cryptoff: CRYPTOFF, cryptsize: CRYPTSIZE };
  assert.throws(() => macho.patchDecrypted(file, { ...base, plain: Buffer.alloc(8) }), /expected 64/);
  assert.throws(() => macho.patchDecrypted(file, { ...base, cryptoff: 0x1000, plain }), /differs/);
  assert.equal(macho.encryptedSlices(file).length, 1);
});

test('macho: non-Mach-O files are ignored', () => {
  const dir = tmpDir('ipaswissknife-macho-');
  const file = path.join(dir, 'x.png');
  fs.writeFileSync(file, Buffer.from('not a macho file at all, just bytes'.repeat(5)));
  assert.deepEqual(macho.encryptedSlices(file), []);
});

// ---- orchestration with every external tool replaced ----

const device = { kind: 'device', id: 'dev1', udid: 'UDID-1', label: 'Test iPhone' };

function fakes({ loadMain = true, installFails = false } = {}) {
  const calls = [];
  const root = tmpDir('ipaswissknife-dec-');
  const deps = {
    inspectIpa: async () => ({ bundleId: 'com.x.app', version: '1.0', appDirName: 'A.app', executable: 'A' }),
    extractIpa: async (_ipa, dest) => {
      const app = path.join(dest, 'Payload', 'A.app');
      fs.mkdirSync(path.join(app, 'Frameworks', 'F.framework'), { recursive: true });
      fs.mkdirSync(path.join(app, 'SC_Info'), { recursive: true });
      fs.writeFileSync(path.join(app, 'A'), thin());
      fs.writeFileSync(path.join(app, 'Frameworks', 'F.framework', 'F'), thin());
      fs.writeFileSync(path.join(app, 'SC_Info', 'A.sinf'), 'x');
      fs.writeFileSync(path.join(app, 'icon.png'), 'png');
      return app;
    },
    installApp: async () => { calls.push('install'); if (installFails) throw new Error('refused'); },
    python: async () => 'py',
    forward: async () => ({ stop: () => calls.push('stop') }),
    dump: async (_py, bundle, dir) => {
      calls.push(`dump:${bundle}`);
      if (!loadMain) return [];
      fs.mkdirSync(dir, { recursive: true });
      const f = path.join(dir, '0.bin');
      fs.writeFileSync(f, plain);
      return [{ path: '/private/var/containers/Bundle/Application/U/A.app/A', cputype: ARM64, cpusubtype: ARM64E, cryptoff: CRYPTOFF, cryptsize: CRYPTSIZE, file: f }];
    },
    repack: async (staging, out) => {
      calls.push('repack');
      const app = path.join(staging, 'Payload', 'A.app');
      assert.equal(fs.existsSync(path.join(app, 'SC_Info')), false, 'SC_Info removed before packing');
      fs.writeFileSync(out, 'zip');
    },
  };
  return { deps, calls, root };
}

test('decrypt: install, dump, patch, repack, with the target left installed', async () => {
  const { deps, calls, root } = fakes();
  const res = await decryptIpa({ ipaPath: '/in.ipa', outputDir: root, target: device }, deps);
  assert.deepEqual(calls, ['install', 'dump:com.x.app', 'repack', 'stop']);
  assert.deepEqual(res.patched, ['A']);
  assert.deepEqual(res.missing, ['Frameworks/F.framework/F'], 'a framework the app never loaded is reported, not hidden');
  assert.equal(path.basename(res.outputPath), 'com.x.app-1.0-decrypted.ipa');
  assert.ok(fs.existsSync(res.outputPath));
  assert.ok(!calls.includes('uninstall'));
});

test('decrypt: a hostile bundle ID or version cannot write outside the output folder', async () => {
  const { deps, root } = fakes();
  deps.inspectIpa = async () => ({ bundleId: '../../escaped', version: '1/../../x', appDirName: 'A.app', executable: 'A' });
  const outputDir = path.join(root, 'out');
  const res = await decryptIpa({ ipaPath: '/in.ipa', outputDir, target: device }, deps);
  assert.equal(path.dirname(res.outputPath), outputDir);
  assert.equal(path.basename(res.outputPath), '.._.._escaped-1_.._.._x-decrypted.ipa');
});

test('decrypt: a refused install is explained', async () => {
  const { deps, root } = fakes({ installFails: true });
  await assert.rejects(decryptIpa({ ipaPath: '/in.ipa', outputDir: root, target: device }, deps), (e) => e.code === 'DECRYPT_INSTALL_FAILED' && /Apple ID/.test(e.hint));
});

test('decrypt: a main binary that never loaded fails instead of shipping ciphertext', async () => {
  const { deps, calls, root } = fakes({ loadMain: false });
  await assert.rejects(decryptIpa({ ipaPath: '/in.ipa', outputDir: root, target: device }, deps), (e) => e.code === 'STILL_ENCRYPTED');
  assert.ok(!calls.includes('repack'));
  assert.ok(calls.includes('stop'), 'port forward is closed on failure');
});

test('decrypt: simulators and missing UDIDs are refused up front', async () => {
  const { deps, calls, root } = fakes();
  await assert.rejects(decryptIpa({ ipaPath: '/in.ipa', outputDir: root, target: { kind: 'simulator', id: 's' } }, deps), (e) => e.code === 'NO_TARGET');
  await assert.rejects(decryptIpa({ ipaPath: '/in.ipa', outputDir: root, target: { ...device, udid: '' } }, deps), (e) => e.code === 'NO_TARGET');
  assert.equal(calls.length, 0);
});

test('decrypt: stillEncrypted lists only encrypted Mach-O files', () => {
  const dir = tmpDir('ipaswissknife-scan-');
  fs.writeFileSync(path.join(dir, 'enc'), thin());
  fs.writeFileSync(path.join(dir, 'dec'), thin({ cryptid: 0 }));
  fs.writeFileSync(path.join(dir, 'a.png'), 'png');
  assert.deepEqual(stillEncrypted(dir), ['enc']);
});
