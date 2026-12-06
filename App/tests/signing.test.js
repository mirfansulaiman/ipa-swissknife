'use strict';
// Integration tests: build a real Mach-O fixture, sign it ad hoc with a synthetic profile,
// and check the result with codesign. Needs macOS with clang.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const ipa = require('../src/ipa');
const { signIpa } = require('../src/signer');
const { tmpDir, makeZip, hasClang, buildFixtureApp, zipDir, fakeProfile, adhoc } = require('./helpers');

const skip = hasClang ? false : 'needs macOS with clang';

function fixtureIpa(opts) {
  const root = tmpDir();
  buildFixtureApp(root, opts);
  const out = path.join(root, 'fixture.ipa');
  zipDir(root, out);
  // Only Payload belongs in the archive; rebuild with just that folder.
  fs.rmSync(out);
  execFileSync('zip', ['-qry', out, 'Payload'], { cwd: root });
  return { root, ipaPath: out };
}

const base = (extra = {}) => {
  const work = tmpDir('ipaswissknife-work-');
  return { work, opts: { workRoot: work, identity: adhoc, profile: fakeProfile(), ...extra } };
};

const leftovers = (work) => fs.readdirSync(work).filter((n) => n.startsWith('ipa-swissknife-'));
const code = async (p) => { try { await p; return 'ok'; } catch (e) { return e.code; } };

test('signs an ipa, embeds the profile and passes codesign verification', { skip }, async () => {
  const { ipaPath, root } = fixtureIpa();
  const { work, opts } = base();
  const out = path.join(root, 'out', 'signed.ipa');
  const events = [];
  const result = await signIpa({ ...opts, ipaPath, outputPath: out, newBundleId: 'com.example.renamed', displayName: 'Renamed', onProgress: (p) => events.push(p) });

  assert.equal(result.bundleId, 'com.example.renamed');
  assert.ok(fs.existsSync(out));
  assert.equal(events.at(-1).percent, 100);
  assert.ok(events.some((e) => e.step === 'Sign components'));
  assert.deepEqual(leftovers(work), [], 'work folder removed');
  assert.ok(!fs.existsSync(`${out}.partial`));

  const check = tmpDir();
  execFileSync('unzip', ['-q', out, '-d', check]);
  const app = path.join(check, 'Payload', 'Fixture.app');
  assert.ok(fs.existsSync(path.join(app, 'embedded.mobileprovision')), 'profile embedded');
  execFileSync('codesign', ['--verify', '--deep', '--strict', app]);
  const info = await ipa.inspectApp(app);
  assert.equal(info.bundleId, 'com.example.renamed');
  const ents = execFileSync('codesign', ['-d', '--entitlements', ':-', app], { stdio: ['ignore', 'pipe', 'ignore'] }).toString();
  assert.match(ents, /ABCDE12345\.com\.example\.renamed/);
  const name = execFileSync('/usr/libexec/PlistBuddy', ['-c', 'Print :CFBundleDisplayName', path.join(app, 'Info.plist')]).toString().trim();
  assert.equal(name, 'Renamed');
});

test('keeps the original bundle id when none is given', { skip }, async () => {
  const { ipaPath, root } = fixtureIpa();
  const { opts } = base();
  const result = await signIpa({ ...opts, ipaPath, outputPath: path.join(root, 's.ipa') });
  assert.equal(result.bundleId, 'com.example.fixture');
});

test('expired profile is refused before any work', { skip }, async () => {
  const { ipaPath, root } = fixtureIpa();
  const { work, opts } = base({ profile: fakeProfile({ expired: true, expiresAt: new Date(Date.now() - 1000) }) });
  const out = path.join(root, 's.ipa');
  assert.equal(await code(signIpa({ ...opts, ipaPath, outputPath: out })), 'PROFILE_EXPIRED');
  assert.ok(!fs.existsSync(out));
  assert.deepEqual(leftovers(work), []);
});

test('expired certificate is refused', { skip }, async () => {
  const { ipaPath, root } = fixtureIpa();
  const { opts } = base({ identity: { sha1: 'AA', name: 'Old', expired: true, problem: '' } });
  assert.equal(await code(signIpa({ ...opts, ipaPath, outputPath: path.join(root, 's.ipa') })), 'CERT_EXPIRED');
});

test('certificate missing from the profile is refused', { skip }, async () => {
  const { ipaPath, root } = fixtureIpa();
  const { opts } = base({ identity: { sha1: 'AA', name: 'Dev', expired: false, problem: '' }, profile: fakeProfile({ certSha1s: ['BB'] }) });
  assert.equal(await code(signIpa({ ...opts, ipaPath, outputPath: path.join(root, 's.ipa') })), 'CERT_NOT_IN_PROFILE');
});

test('bundle id outside the profile pattern is refused and cleaned up', { skip }, async () => {
  const { ipaPath, root } = fixtureIpa({ bundleId: 'org.elsewhere.app' });
  const { work, opts } = base();
  assert.equal(await code(signIpa({ ...opts, ipaPath, outputPath: path.join(root, 's.ipa') })), 'BUNDLE_ID_MISMATCH');
  assert.deepEqual(leftovers(work), []);
});

test('a new bundle id can bring the app inside the profile', { skip }, async () => {
  const { ipaPath, root } = fixtureIpa({ bundleId: 'org.elsewhere.app' });
  const { opts } = base();
  const result = await signIpa({ ...opts, ipaPath, outputPath: path.join(root, 's.ipa'), newBundleId: 'com.example.fixed' });
  assert.equal(result.bundleId, 'com.example.fixed');
});

test('extension outside the profile is refused, and removable', { skip }, async () => {
  const { ipaPath, root } = fixtureIpa({ extension: 'org.elsewhere.share' });
  const { opts } = base();
  assert.equal(await code(signIpa({ ...opts, ipaPath, outputPath: path.join(root, 's.ipa') })), 'EXTENSION_MISMATCH');
  const result = await signIpa({ ...opts, ipaPath, outputPath: path.join(root, 's2.ipa'), removeExtensions: true });
  assert.ok(result.warnings.some((w) => /removed/i.test(w)));
});

test('invalid new bundle id is refused', { skip }, async () => {
  const { ipaPath, root } = fixtureIpa();
  const { opts } = base();
  assert.equal(await code(signIpa({ ...opts, ipaPath, outputPath: path.join(root, 's.ipa'), newBundleId: 'bad id!' })), 'BUNDLE_ID_INVALID');
});

test('cancelling stops the run and leaves no output', { skip }, async () => {
  const { ipaPath, root } = fixtureIpa();
  const { work, opts } = base();
  const ctl = new AbortController();
  const out = path.join(root, 's.ipa');
  const run = signIpa({ ...opts, ipaPath, outputPath: out, signal: ctl.signal, onProgress: (p) => { if (p.stepIndex === 3) ctl.abort(); } });
  await assert.rejects(run, (e) => e.cancelled === true);
  assert.ok(!fs.existsSync(out));
  assert.ok(!fs.existsSync(`${out}.partial`));
  assert.deepEqual(leftovers(work), []);
});

// ---------- hostile and broken input ----------
const write = (name, data) => {
  const f = path.join(tmpDir(), name);
  fs.writeFileSync(f, data);
  return f;
};

test('input: text file renamed to .ipa is reported as damaged', { skip }, async () => {
  assert.equal(await code(ipa.validateIpa(write('a.ipa', 'hello world'))), 'CORRUPT_IPA');
});

test('input: empty file is reported as damaged', { skip }, async () => {
  assert.equal(await code(ipa.validateIpa(write('a.ipa', ''))), 'CORRUPT_IPA');
});

test('input: truncated archive is reported as damaged', { skip }, async () => {
  const { ipaPath } = fixtureIpa();
  const whole = fs.readFileSync(ipaPath);
  assert.equal(await code(ipa.validateIpa(write('cut.ipa', whole.subarray(0, Math.floor(whole.length / 2))))), 'CORRUPT_IPA');
});

test('input: a flipped byte inside the data fails the integrity test', { skip }, async () => {
  const f = write('flip.ipa', makeZip([{ name: 'Payload/A.app/Info.plist', data: 'x'.repeat(200) }]));
  const buf = fs.readFileSync(f);
  buf[60] ^= 0xff;
  fs.writeFileSync(f, buf);
  assert.equal(await code(ipa.validateIpa(f)), 'CORRUPT_IPA');
});

test('input: a zip without Payload/*.app is not an iOS app', { skip }, async () => {
  assert.equal(await code(ipa.validateIpa(write('b.ipa', makeZip([{ name: 'readme.txt', data: 'hi' }])))), 'INVALID_IPA');
});

test('input: path traversal entries are rejected before extraction', { skip }, async () => {
  const f = write('evil.ipa', makeZip([{ name: 'Payload/A.app/Info.plist', data: '<plist/>' }, { name: '../escape.txt', data: 'x' }]));
  assert.equal(await code(ipa.validateIpa(f)), 'UNSAFE_ARCHIVE');
});

test('input: a link that escapes the extraction folder is rejected', { skip }, async () => {
  const { root } = fixtureIpa();
  fs.symlinkSync('/etc', path.join(root, 'Payload', 'Fixture.app', 'escape'));
  const out = path.join(root, 'link.ipa');
  execFileSync('zip', ['-qry', out, 'Payload'], { cwd: root });
  const dest = tmpDir();
  assert.equal(await code(ipa.extractIpa(out, dest)), 'UNSAFE_ARCHIVE');
});

test('install input: unsigned ipa has no embedded profile, signed one is read', { skip }, async () => {
  const { ipaPath, root } = fixtureIpa();
  assert.equal(await ipa.embeddedProfile(ipaPath, 'Fixture.app', { workRoot: tmpDir() }), null);

  const { opts } = base();
  const signed = path.join(root, 'signed.ipa');
  await signIpa({ ...opts, ipaPath, outputPath: signed });
  const info = await ipa.inspectIpa(signed, { workRoot: tmpDir() });
  assert.equal(info.hasEmbeddedProfile, true);
  // The fixture embeds a placeholder, so decoding it must fail loudly rather than guess.
  assert.equal(await code(ipa.embeddedProfile(signed, info.appDirName, { workRoot: tmpDir() })), 'PROFILE_INVALID');
});

test('input: a valid archive reports its facts without extracting it', { skip }, async () => {
  const { ipaPath } = fixtureIpa({ extension: 'com.example.share' });
  const info = await ipa.inspectIpa(ipaPath, { workRoot: tmpDir() });
  assert.equal(info.bundleId, 'com.example.fixture');
  assert.equal(info.version, '1.2.3');
  assert.deepEqual(info.extensions, ['Share.appex']);
  assert.equal(info.platform, 'MACOS', 'the fixture is a macOS binary, detected as such');
});
