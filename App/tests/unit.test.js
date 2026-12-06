'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { X509Certificate } = require('node:crypto');

const plist = require('../src/plist');
const { explain, AppError } = require('../src/errors');
const profiles = require('../src/profiles');
const identities = require('../src/identities');
const devices = require('../src/devices');
const { preflight, buildEntitlements } = require('../src/signer');
const { tmpDir, isMac, fakeProfile } = require('./helpers');

// ---------- plist ----------
test('plist: round trips every supported type', () => {
  const value = {
    s: 'a & b < c', n: 7, r: 1.5, t: true, f: false,
    d: new Date('2030-01-02T03:04:05Z'), b: Buffer.from('hello'), a: ['x', { y: 1 }], e: {},
  };
  const back = plist.parse(plist.build(value));
  assert.equal(back.s, 'a & b < c');
  assert.equal(back.n, 7);
  assert.equal(back.r, 1.5);
  assert.equal(back.t, true);
  assert.equal(back.f, false);
  assert.equal(back.d.toISOString(), '2030-01-02T03:04:05.000Z');
  assert.equal(back.b.toString(), 'hello');
  assert.deepEqual(back.a, ['x', { y: 1 }]);
  assert.deepEqual(back.e, {});
});

test('plist: rejects malformed input', () => {
  assert.throws(() => plist.parse('<plist><dict><key>a</key></dict></plist>'));
  assert.throws(() => plist.parse('no plist here'));
});

// ---------- error guidance ----------
test('errors: maps known tool output to guidance', () => {
  const cases = [
    ['CSSMERR_TP_CERT_EXPIRED', 'CERT_EXPIRED'],
    ['errSecInternalComponent', 'KEYCHAIN_LOCKED'],
    ['no identity found', 'NO_IDENTITY'],
    ['End-of-central-directory signature not found', 'CORRUPT_IPA'],
    ['The device is locked', 'DEVICE_LOCKED'],
    ['Developer Mode is disabled', 'DEVELOPER_MODE'],
    ['No devices found', 'DEVICE_NOT_CONNECTED'],
    ['No space left on device', 'DISK_FULL'],
    ['Unable to boot device in current state: Shutdown', 'SIMULATOR_BOOT'],
  ];
  for (const [text, code] of cases) {
    const e = explain(text);
    assert.equal(e.code, code, text);
    assert.ok(e.hint.length > 10, `${code} has guidance`);
  }
  assert.equal(explain('something odd').code, 'UNKNOWN');
  assert.equal(explain(new AppError('X', 'T', 'H', 'D')).code, 'X');
});

// ---------- profiles ----------
const base = () => ({
  UUID: 'u-1', Name: 'Dev', TeamIdentifier: ['TEAM123456'],
  ExpirationDate: new Date(Date.now() + 40 * 86400000),
  Entitlements: { 'application-identifier': 'TEAM123456.com.acme.*', 'get-task-allow': true },
  ProvisionedDevices: ['AAA'],
});

test('profiles: classifies type and state', () => {
  assert.equal(profiles.summarize(base()).type, 'development');
  assert.equal(profiles.summarize({ ...base(), Entitlements: { 'application-identifier': 'T.x', 'get-task-allow': false } }).type, 'ad-hoc');
  const store = base(); delete store.ProvisionedDevices; store.Entitlements['get-task-allow'] = false;
  assert.equal(profiles.summarize(store).type, 'app-store');
  assert.equal(profiles.summarize({ ...base(), ProvisionsAllDevices: true }).type, 'enterprise');

  assert.equal(profiles.summarize(base()).state, 'valid');
  assert.equal(profiles.summarize({ ...base(), ExpirationDate: new Date(Date.now() + 3 * 86400000) }).state, 'expiring');
  const gone = profiles.summarize({ ...base(), ExpirationDate: new Date(Date.now() - 1000) });
  assert.equal(gone.state, 'expired');
  assert.equal(gone.expired, true);
  assert.equal(profiles.summarize({ ...base(), ExpirationDate: undefined }).expired, true, 'missing date counts as expired');
});

test('profiles: bundle id matching handles wildcards', () => {
  const p = profiles.summarize(base());
  assert.equal(p.bundlePattern, 'com.acme.*');
  assert.ok(profiles.matchesBundleId(p, 'com.acme.app'));
  assert.ok(!profiles.matchesBundleId(p, 'com.other.app'));
  assert.ok(profiles.matchesBundleId({ bundlePattern: '*' }, 'any.thing'));
  assert.ok(profiles.matchesBundleId({ bundlePattern: 'com.acme.exact' }, 'com.acme.exact'));
  assert.ok(!profiles.matchesBundleId({ bundlePattern: 'com.acme.exact' }, 'com.acme.exact2'));
});

test('profiles: certificate fingerprints come from the embedded certificates', { skip: !isMac }, () => {
  const dir = tmpDir();
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=fixture', '-days', '1', '-keyout', path.join(dir, 'k.pem'), '-out', path.join(dir, 'c.pem')], { stdio: 'ignore' });
  const cert = new X509Certificate(fs.readFileSync(path.join(dir, 'c.pem')));
  const p = profiles.summarize({ ...base(), DeveloperCertificates: [cert.raw] });
  assert.deepEqual(p.certSha1s, [cert.fingerprint.replace(/:/g, '').toUpperCase()]);
});

test('profiles: importing a corrupted file is refused', { skip: !isMac }, async () => {
  const dir = tmpDir();
  const bad = path.join(dir, 'bad.mobileprovision');
  fs.writeFileSync(bad, 'garbage');
  await assert.rejects(profiles.importProfile(bad, { dest: path.join(dir, 'out') }), (e) => e.code === 'PROFILE_INVALID');
  assert.ok(!fs.existsSync(path.join(dir, 'out')), 'nothing copied');
});

test('profiles: listing a missing folder returns an empty result', async () => {
  const res = await profiles.listProfiles({ dirs: ['/nonexistent/profiles'] });
  assert.deepEqual(res.profiles, []);
});

// ---------- identities ----------
test('identities: parses valid and expired entries', () => {
  const text = `  1) 1111111111111111111111111111111111111111 "Apple Development: Dev One (TEAM123456)"
  2) 2222222222222222222222222222222222222222 "Apple Distribution: Acme (TEAM123456)" (CSSMERR_TP_CERT_EXPIRED)
     2 identities found`;
  const list = identities.parseIdentities(text);
  assert.equal(list.length, 2);
  assert.equal(list[0].teamId, 'TEAM123456');
  assert.equal(list[0].problem, '');
  assert.equal(list[1].problem, 'CSSMERR_TP_CERT_EXPIRED');
  assert.ok(identities.identityMatchesProfile({ sha1: 'AA' }, { certSha1s: ['AA', 'BB'] }));
  assert.ok(!identities.identityMatchesProfile({ sha1: 'CC' }, { certSha1s: ['AA'] }));
});

// ---------- preflight ----------
test('preflight: each failure has its own code', () => {
  const id = { sha1: 'AA', name: 'Dev', expired: false, problem: '' };
  const prof = fakeProfile({ certSha1s: ['AA'] });
  const code = (args) => { try { preflight({ platform: 'darwin', ...args }); return 'ok'; } catch (e) { return e.code; } };
  assert.equal(code({ identity: id, profile: prof }), 'ok');
  assert.equal(code({ identity: id, profile: prof, platform: 'linux' }), 'NOT_MACOS');
  assert.equal(code({ identity: id, profile: null }), 'NO_PROFILE');
  assert.equal(code({ identity: null, profile: prof }), 'NO_IDENTITY');
  assert.equal(code({ identity: id, profile: { ...prof, expired: true } }), 'PROFILE_EXPIRED');
  assert.equal(code({ identity: { ...id, expired: true }, profile: prof }), 'CERT_EXPIRED');
  assert.equal(code({ identity: { ...id, problem: 'CSSMERR_TP_NOT_TRUSTED' }, profile: prof }), 'NO_IDENTITY');
  assert.equal(code({ identity: { ...id, sha1: 'ZZ' }, profile: prof }), 'CERT_NOT_IN_PROFILE');
});

test('entitlements: wildcard app ids become concrete', () => {
  const ents = buildEntitlements(fakeProfile(), 'com.example.app');
  assert.equal(ents['application-identifier'], 'ABCDE12345.com.example.app');
  assert.deepEqual(ents['keychain-access-groups'], ['ABCDE12345.com.example.app']);
});

// ---------- device checks ----------
const sim = { kind: 'simulator', id: 's', state: 'Booted', os: '18.1' };
const phone = { kind: 'device', id: 'd', udid: '00008110-001A2B3C4D5E6F70', os: '18.0', connected: true, paired: true };
const appDevice = { platform: 'IOS', archs: ['arm64'], minOS: '15.0' };
const failed = (r) => r.checks.filter((c) => c.status === 'fail').map((c) => c.id);

test('devices: a device build is blocked on a simulator', () => {
  const r = devices.evaluatePreInstall({ target: sim, app: appDevice });
  assert.equal(r.ok, false);
  assert.deepEqual(failed(r), ['platform']);
  assert.match(r.checks.find((c) => c.id === 'platform').detail, /iphonesimulator/);
});

test('devices: a simulator build is accepted by a simulator', () => {
  assert.equal(devices.evaluatePreInstall({ target: sim, app: { ...appDevice, platform: 'IOSSIMULATOR' } }).ok, true);
});

test('devices: real device needs the UDID in the profile', () => {
  const ok = devices.evaluatePreInstall({ target: phone, app: appDevice, profile: fakeProfile() });
  assert.equal(ok.ok, true);
  const other = devices.evaluatePreInstall({ target: { ...phone, udid: '0000-OTHER' }, app: appDevice, profile: fakeProfile() });
  assert.deepEqual(failed(other), ['udid']);
  const store = devices.evaluatePreInstall({ target: phone, app: appDevice, profile: fakeProfile({ type: 'app-store', devices: [] }) });
  assert.deepEqual(failed(store), ['udid']);
  const ent = devices.evaluatePreInstall({ target: phone, app: appDevice, profile: fakeProfile({ type: 'enterprise', devices: [] }) });
  assert.equal(ent.ok, true);
});

test('devices: disconnected, untrusted, expired and old-OS targets fail', () => {
  assert.deepEqual(failed(devices.evaluatePreInstall({ target: { ...phone, connected: false }, app: appDevice, profile: fakeProfile() })), ['target']);
  assert.deepEqual(failed(devices.evaluatePreInstall({ target: { ...phone, paired: false }, app: appDevice, profile: fakeProfile() })), ['paired']);
  assert.deepEqual(failed(devices.evaluatePreInstall({ target: phone, app: appDevice, profile: fakeProfile({ expired: true }) })), ['profile']);
  assert.deepEqual(failed(devices.evaluatePreInstall({ target: { ...phone, os: '14.8' }, app: appDevice, profile: fakeProfile() })), ['os']);
  assert.deepEqual(failed(devices.evaluatePreInstall({ target: phone, app: { ...appDevice, platform: 'IOSSIMULATOR' }, profile: fakeProfile() })), ['platform']);
});

test('devices: an unsigned .ipa is refused by a real device but fine on a simulator', () => {
  assert.deepEqual(failed(devices.evaluatePreInstall({ target: phone, app: appDevice, profile: null })), ['profile']);
  assert.equal(devices.evaluatePreInstall({ target: sim, app: { ...appDevice, platform: 'IOSSIMULATOR' }, profile: null }).ok, true);
});

test('devices: version comparison and udid normalisation', () => {
  assert.ok(devices.versionAtLeast('18.1', '15.0'));
  assert.ok(devices.versionAtLeast('15', '15.0.0'));
  assert.ok(!devices.versionAtLeast('14.8.1', '15.0'));
  assert.ok(devices.versionAtLeast('', ''));
  assert.equal(devices.normUdid('0000FE01-957B'), '0000fe01957b');
});
