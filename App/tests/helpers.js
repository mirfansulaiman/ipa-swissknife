'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const { execFileSync, spawnSync } = require('node:child_process');

function tmpDir(prefix = 'ipaswissknife-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

// Builds a stored (uncompressed) zip so tests can craft hostile archives that `zip` refuses to make.
function makeZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const { name, data = '' } of entries) {
    const nameBuf = Buffer.from(name);
    const dataBuf = Buffer.from(data);
    const crc = zlib.crc32(dataBuf);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(dataBuf.length, 18);
    local.writeUInt32LE(dataBuf.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    locals.push(local, nameBuf, dataBuf);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(dataBuf.length, 20);
    central.writeUInt32LE(dataBuf.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, nameBuf);
    offset += local.length + nameBuf.length + dataBuf.length;
  }
  const centralBuf = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralBuf.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, centralBuf, end]);
}

const isMac = process.platform === 'darwin';
const hasClang = isMac && spawnSync('clang', ['--version']).status === 0;

// A minimal iOS-shaped bundle: Info.plist at the root, a real Mach-O, one dylib.
function buildFixtureApp(root, { bundleId = 'com.example.fixture', extension = null } = {}) {
  const app = path.join(root, 'Payload', 'Fixture.app');
  fs.mkdirSync(path.join(app, 'Frameworks'), { recursive: true });
  const src = path.join(root, 'main.c');
  fs.writeFileSync(src, 'int main(void){return 0;}\n');
  execFileSync('clang', ['-o', path.join(app, 'Fixture'), src]);
  fs.writeFileSync(path.join(root, 'lib.c'), 'int fixture_value(void){return 7;}\n');
  execFileSync('clang', ['-dynamiclib', '-o', path.join(app, 'Frameworks', 'libfixture.dylib'), path.join(root, 'lib.c')]);
  fs.writeFileSync(path.join(app, 'Info.plist'), `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>${bundleId}</string>
<key>CFBundleExecutable</key><string>Fixture</string>
<key>CFBundleName</key><string>Fixture</string>
<key>CFBundleShortVersionString</key><string>1.2.3</string>
<key>CFBundleVersion</key><string>45</string>
<key>MinimumOSVersion</key><string>15.0</string>
</dict></plist>
`);
  if (extension) {
    const ext = path.join(app, 'PlugIns', 'Share.appex');
    fs.mkdirSync(ext, { recursive: true });
    fs.writeFileSync(path.join(ext, 'Info.plist'), `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>${extension}</string>
<key>CFBundleExecutable</key><string>Share</string>
</dict></plist>
`);
  }
  return app;
}

function zipDir(dir, out) {
  execFileSync('zip', ['-qry', out, '.'], { cwd: dir });
}

function fakeProfile(overrides = {}) {
  const dir = tmpDir('ipaswissknife-prof-');
  const file = path.join(dir, 'fake.mobileprovision');
  fs.writeFileSync(file, 'not a real profile; signer only copies it');
  return {
    uuid: '11111111-2222-3333-4444-555555555555',
    name: 'Fixture Development',
    teamId: 'ABCDE12345',
    teamName: 'Fixture Team',
    bundlePattern: 'com.example.*',
    type: 'development',
    platform: ['iOS'],
    devices: ['00008110-001A2B3C4D5E6F70'],
    certSha1s: [],
    entitlements: { 'application-identifier': 'ABCDE12345.com.example.*', 'get-task-allow': true, 'keychain-access-groups': ['ABCDE12345.*'] },
    expiresAt: new Date(Date.now() + 30 * 86400000),
    expired: false,
    daysLeft: 30,
    state: 'valid',
    path: file,
    ...overrides,
  };
}

const adhoc = { sha1: '-', name: 'ad-hoc', valid: true, expired: false, problem: '' };

module.exports = { tmpDir, makeZip, isMac, hasClang, buildFixtureApp, zipDir, fakeProfile, adhoc };
