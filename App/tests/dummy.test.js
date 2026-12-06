'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const dummy = require('../src/dummy');
const { parseTeams } = require('../src/xcodeTeams');
const { explain } = require('../src/errors');
const { tmpDir, isMac, fakeProfile } = require('./helpers');

const TEAM = 'ABCDE12345';
const BID = 'com.ipasigner.dabcde12345';
const code = async (p) => { try { await p; return 'ok'; } catch (e) { return e.code; } };

test('teams: parsed from Xcode preferences, free teams last, duplicates dropped', () => {
  const raw = {
    IDEProvisioningTeamByIdentifier: {
      one: [{ teamID: 'FREE000001', teamName: 'Personal', isFreeProvisioningTeam: true, teamType: 'Personal Team' }],
      two: [{ teamID: 'PAID000002', teamName: 'Acme', isFreeProvisioningTeam: false, teamType: 'Company' }, { teamID: 'FREE000001', teamName: 'Personal' }],
    },
  };
  const teams = parseTeams(raw);
  assert.deepEqual(teams.map((t) => t.teamId), ['PAID000002', 'FREE000001']);
  assert.equal(teams[1].free, true);
  assert.deepEqual(parseTeams({}), []);
  assert.deepEqual(parseTeams({ IDEProvisioningTeamByIdentifier: { x: [{ teamID: 'bad id' }] } }), [], 'malformed team ids are ignored');
});

test('placeholder: input is validated before anything runs', () => {
  assert.throws(() => dummy.validate({ teamId: 'short', bundleId: BID }), (e) => e.code === 'TEAM_INVALID');
  assert.throws(() => dummy.validate({ teamId: TEAM, bundleId: 'nodots' }), (e) => e.code === 'BUNDLE_ID_INVALID');
  assert.throws(() => dummy.validate({ teamId: TEAM, bundleId: 'com.x; rm -rf ~' }), (e) => e.code === 'BUNDLE_ID_INVALID');
  assert.throws(() => dummy.validate({ teamId: 'ABCDE12345; ls', bundleId: BID }), (e) => e.code === 'TEAM_INVALID');
  dummy.validate({ teamId: TEAM, bundleId: BID });
  assert.equal(dummy.suggestBundleId(TEAM), BID);
});

test('placeholder: project carries the team and bundle id, and the build is an argument array', () => {
  const dir = tmpDir();
  const proj = dummy.writeProject(dir, { teamId: TEAM, bundleId: BID });
  const text = fs.readFileSync(path.join(proj, 'project.pbxproj'), 'utf8');
  assert.match(text, new RegExp(`DEVELOPMENT_TEAM = ${TEAM};`));
  assert.match(text, new RegExp(`PRODUCT_BUNDLE_IDENTIFIER = "${BID}";`));
  assert.ok(fs.existsSync(path.join(dir, 'main.m')));
  const args = dummy.buildArgs({ project: proj, derived: '/tmp/dd', teamId: TEAM, bundleId: BID, deviceUdid: '' });
  assert.ok(args.includes('-allowProvisioningUpdates') && args.includes('-allowProvisioningDeviceRegistration'));
  assert.ok(args.includes('generic/platform=iOS'));
  assert.ok(dummy.buildArgs({ project: proj, derived: '/tmp/dd', teamId: TEAM, bundleId: BID, deviceUdid: 'UDID-1' }).includes('id=UDID-1'));
});

const iosSdk = isMac && spawnSync('xcodebuild', ['-showsdks']).stdout?.toString().includes('iphoneos');
test('placeholder: the generated project compiles into an iOS device app', { skip: iosSdk ? false : 'needs Xcode with the iOS SDK', timeout: 240000 }, () => {
  const dir = tmpDir();
  const proj = dummy.writeProject(dir, { teamId: TEAM, bundleId: BID });
  execFileSync('xcodebuild', ['-project', proj, '-scheme', 'Dummy', '-destination', 'generic/platform=iOS', '-derivedDataPath', path.join(dir, 'dd'), 'CODE_SIGNING_ALLOWED=NO', 'build'], { cwd: dir, stdio: 'ignore' });
  const bin = path.join(dir, 'dd', 'Build', 'Products', 'Debug-iphoneos', 'Dummy.app', 'Dummy');
  assert.match(execFileSync('vtool', ['-show-build', bin]).toString(), /platform IOS\b/);
});

// ---------- flow, with Xcode replaced ----------
function deps({ profilesAfter, identities = [], onBuild }) {
  let built = false;
  return {
    built: () => built,
    listProfiles: async () => ({ profiles: built ? profilesAfter : [] }),
    listIdentities: async () => identities,
    build: async (args) => { built = true; if (onBuild) onBuild(args); return { code: 0 }; },
  };
}
const cert = { sha1: 'AA', name: 'Apple Development: Dev (ABCDE12345)', valid: true, expired: false, problem: '' };
const prof = (over = {}) => fakeProfile({ teamId: TEAM, bundlePattern: BID, certSha1s: ['AA'], ...over });

test('placeholder: builds, finds the new profile and its certificate', async () => {
  const d = deps({ profilesAfter: [prof()], identities: [cert] });
  const seen = [];
  const r = await dummy.createDummy({ teamId: TEAM, bundleId: BID, onProgress: (p) => seen.push(p.step) }, d);
  assert.equal(d.built(), true);
  assert.equal(r.reused, false);
  assert.equal(r.identitySha1, 'AA');
  assert.equal(r.bundleId, BID);
  assert.deepEqual(seen.slice(0, 4), dummy.STEPS);
});

test('placeholder: an existing valid profile is reused, so no App ID is spent', async () => {
  const d = { built: () => false, listProfiles: async () => ({ profiles: [prof()] }), listIdentities: async () => [cert], build: async () => { throw new Error('must not build'); } };
  const r = await dummy.createDummy({ teamId: TEAM, bundleId: BID }, d);
  assert.equal(r.reused, true);
});

test('placeholder: an expired profile is not reused', async () => {
  let built = false;
  const d = {
    listProfiles: async () => ({ profiles: built ? [prof()] : [prof({ expired: true, expiresAt: new Date(Date.now() - 1000) })] }),
    listIdentities: async () => [cert],
    build: async () => { built = true; return {}; },
  };
  const r = await dummy.createDummy({ teamId: TEAM, bundleId: BID }, d);
  assert.equal(built, true);
  assert.equal(r.reused, false);
});

test('placeholder: no profile after the build, or no matching certificate, is reported', async () => {
  assert.equal(await code(dummy.createDummy({ teamId: TEAM, bundleId: BID }, deps({ profilesAfter: [], identities: [cert] }))), 'DUMMY_NO_PROFILE');
  assert.equal(await code(dummy.createDummy({ teamId: TEAM, bundleId: BID }, deps({ profilesAfter: [prof({ certSha1s: ['ZZ'] })], identities: [cert] }))), 'DUMMY_NO_CERT');
  assert.equal(await code(dummy.createDummy({ teamId: TEAM, bundleId: BID }, deps({ profilesAfter: [prof()], identities: [{ ...cert, valid: false, expired: true }] }))), 'DUMMY_NO_CERT');
});

test('placeholder: a failing Xcode build surfaces its error, and the work folder is removed', async () => {
  const work = tmpDir();
  const d = { listProfiles: async () => ({ profiles: [] }), listIdentities: async () => [], build: async () => { const e = new Error('x'); e.code = 'XCODE_NO_ACCOUNT'; throw e; } };
  assert.equal(await code(dummy.createDummy({ teamId: TEAM, bundleId: BID, workRoot: work }, d)), 'XCODE_NO_ACCOUNT');
  assert.deepEqual(fs.readdirSync(work), []);
});

test('placeholder: replace removes the stored profile first and always rebuilds', async () => {
  const removed = [];
  let built = false;
  const d = {
    listProfiles: async () => ({ profiles: removed.length && !built ? [] : [prof()] }),
    listIdentities: async () => [cert],
    removeProfile: async (uuid, o) => { removed.push([uuid, typeof o.trash]); },
    build: async () => { built = true; return {}; },
  };
  const r = await dummy.createDummy({ teamId: TEAM, bundleId: BID, replace: true, trash: async () => {} }, d);
  assert.deepEqual(removed, [[prof().uuid, 'function']]);
  assert.equal(built, true);
  assert.equal(r.reused, false);
});

// ---------- deleting ----------
const profiles = require('../src/profiles');
const identities = require('../src/identities');
const U1 = '11111111-2222-3333-4444-555555555555';
const U2 = '99999999-8888-7777-6666-000000000000';

test('delete profile: removes only files for that UUID, through trash when given', async () => {
  const a = tmpDir(); const b = tmpDir();
  for (const [dir, uuid] of [[a, U1], [b, U1], [a, U2]]) fs.writeFileSync(path.join(dir, `${uuid}.mobileprovision`), 'x');
  fs.writeFileSync(path.join(a, 'notes.txt'), 'keep');
  const trashed = [];
  const removed = await profiles.deleteProfile(U1, { dirs: [a, b], trash: async (f) => { trashed.push(f); fs.rmSync(f); } });
  assert.equal(removed.length, 2);
  assert.equal(trashed.length, 2);
  assert.ok(fs.existsSync(path.join(a, `${U2}.mobileprovision`)), 'other profile untouched');
  assert.ok(fs.existsSync(path.join(a, 'notes.txt')));
  assert.ok(!fs.existsSync(path.join(a, `${U1}.mobileprovision`)));
});

test('delete profile: without trash it removes directly, and bad ids are refused', async () => {
  const a = tmpDir();
  fs.writeFileSync(path.join(a, `${U1}.mobileprovision`), 'x');
  assert.equal((await profiles.deleteProfile(U1, { dirs: [a] })).length, 1);
  assert.deepEqual(await profiles.deleteProfile(U1, { dirs: [a] }), []);
  for (const bad of ['', '../etc/passwd', 'x', undefined, `${U1}/../x`]) {
    assert.equal(await code(profiles.deleteProfile(bad, { dirs: [a] })), 'PROFILE_INVALID', String(bad));
  }
});

test('delete certificate: passes an exact hash to security, and refuses anything else', async () => {
  const sha = 'A'.repeat(40);
  let call;
  await identities.deleteIdentity(sha, { keychain: '/k.keychain-db', runner: async (cmd, args) => { call = [cmd, args]; return { code: 0, stdout: '', stderr: '' }; } });
  assert.deepEqual(call, ['security', ['delete-identity', '-Z', sha, '/k.keychain-db']]);
  for (const bad of ['', '-', 'a'.repeat(40), `${sha}; rm -rf ~`, 'A'.repeat(39)]) {
    assert.equal(await code(identities.deleteIdentity(bad, { runner: async () => { throw new Error('must not run'); } })), 'NO_IDENTITY', bad);
  }
  assert.equal(await code(identities.deleteIdentity(sha, { runner: async () => ({ code: 44, stdout: '', stderr: 'could not find identity' }) })), 'NO_IDENTITY');
});

test('placeholder: refused off macOS and when cancelled', async () => {
  assert.equal(await code(dummy.createDummy({ teamId: TEAM, bundleId: BID, process: { platform: 'linux' } }, deps({ profilesAfter: [] }))), 'NOT_MACOS');
  const ctl = new AbortController();
  ctl.abort();
  const d = deps({ profilesAfter: [prof()], identities: [cert] });
  await assert.rejects(dummy.createDummy({ teamId: TEAM, bundleId: BID, signal: ctl.signal }, d), (e) => e.cancelled === true);
  assert.equal(d.built(), false);
});

test('errors: Xcode signing failures map to guidance', () => {
  const cases = [
    ['error: No Account for Team "ABCDE12345"', 'XCODE_NO_ACCOUNT'],
    ['Your session has expired. Please sign in again', 'XCODE_SESSION'],
    ['You have reached the maximum number of registered App IDs', 'APPID_LIMIT'],
    ['Failed Registering Bundle Identifier: The app identifier "x" cannot be registered to your development team', 'BUNDLE_TAKEN'],
    ['Your team has no devices from which to generate a provisioning profile. Connect a device to use for development.', 'DEVICE_NEEDED'],
    ['You must accept the Apple Developer Program License Agreement', 'AGREEMENT'],
  ];
  for (const [text, c] of cases) {
    const e = explain(text);
    assert.equal(e.code, c, text);
    assert.ok(e.hint.length > 20);
  }
});

test('placeholder: with a device it is installed after the build and never removed', async () => {
  const calls = [];
  const d = deps({ profilesAfter: [prof()], identities: [cert] });
  d.installApp = async (udid, app) => { calls.push([udid, path.basename(app)]); };
  await dummy.createDummy({ teamId: TEAM, bundleId: BID, deviceUdid: 'UDID-1' }, d);
  assert.deepEqual(calls, [['UDID-1', 'Dummy.app']]);
  const none = [];
  const d2 = deps({ profilesAfter: [prof()], identities: [cert] });
  d2.installApp = async () => none.push(1);
  await dummy.createDummy({ teamId: TEAM, bundleId: BID }, d2);
  assert.equal(none.length, 0, 'no device chosen, nothing to install');
});
