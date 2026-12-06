'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { provisionSignInstall } = require('../src/pipeline');

const TEAM = 'ABCDE12345';
const BID = 'com.ipasigner.dabcde12345';
const device = { kind: 'device', id: 'd1', udid: 'UDID-1', label: 'Phone' };

function fakes({ reusedFirst = false, devicesByCall = [['UDID-1']] } = {}) {
  const calls = [];
  let n = 0;
  const deps = {
    createDummy: async (o) => {
      calls.push(['createDummy', o.replace, o.deviceUdid]);
      n += 1;
      return { profileUuid: `p${n}`, identitySha1: 'SHA', reused: reusedFirst && n === 1 };
    },
    listProfiles: async () => ({
      profiles: devicesByCall.map((d, i) => ({ uuid: `p${i + 1}`, type: 'development', devices: d })),
    }),
    listIdentities: async () => [{ sha1: 'SHA' }],
    signIpa: async (o) => { calls.push(['signIpa', o.newBundleId, o.profile.uuid]); return { outputPath: o.outputPath }; },
    inspectIpa: async () => ({ appDirName: 'A.app' }),
    embeddedProfile: async () => ({ uuid: 'emb' }),
    installIpa: async (o) => { calls.push(['installIpa', o.ipaPath]); return { post: { ok: true } }; },
  };
  return { deps, calls };
}
const base = { ipaPath: '/in.ipa', outputPath: '/out.ipa', teamId: TEAM, bundleId: BID, target: device };

test('pipeline: profile, sign, install run in order with the device registered', async () => {
  const { deps, calls } = fakes();
  await provisionSignInstall(base, deps);
  assert.deepEqual(calls, [['createDummy', false, 'UDID-1'], ['signIpa', BID, 'p1'], ['installIpa', '/out.ipa']]);
});

test('pipeline: a reused profile missing the device is recreated once', async () => {
  const { deps, calls } = fakes({ reusedFirst: true, devicesByCall: [['OTHER'], ['UDID-1']] });
  await provisionSignInstall(base, deps);
  assert.deepEqual(calls.filter((c) => c[0] === 'createDummy').map((c) => c[1]), [false, true]);
  assert.deepEqual(calls.find((c) => c[0] === 'signIpa'), ['signIpa', BID, 'p2']);
});

test('pipeline: a device target without a UDID stops before Xcode runs', async () => {
  const { deps, calls } = fakes();
  await assert.rejects(provisionSignInstall({ ...base, target: { ...device, udid: '' } }, deps), (e) => e.code === 'NO_UDID');
  assert.equal(calls.length, 0);
});

test('pipeline: a simulator needs no device registration', async () => {
  const { deps, calls } = fakes();
  await provisionSignInstall({ ...base, target: { kind: 'simulator', id: 's1' } }, deps);
  assert.equal(calls[0][2], '');
});
