'use strict';
// The Xcode "Run on device" sequence in one call: ensure the team has an App ID,
// certificate and a profile that lists the target device, re-sign the .ipa with it,
// then install and confirm. Each stage is the existing module; this only orders them.
const os = require('node:os');
const dummy = require('./dummy');
const signer = require('./signer');
const devices = require('./devices');
const ipa = require('./ipa');
const profiles = require('./profiles');
const identities = require('./identities');
const { AppError } = require('./errors');

const defaults = {
  createDummy: (o) => dummy.createDummy(o),
  listProfiles: () => profiles.listProfiles(),
  listIdentities: () => identities.listIdentities(),
  signIpa: (o) => signer.signIpa(o),
  inspectIpa: (p, o) => ipa.inspectIpa(p, o),
  embeddedProfile: (p, dir) => ipa.embeddedProfile(p, dir),
  installIpa: (o) => devices.installIpa(o),
};

// Xcode adds a missing device to the profile and regenerates it. A profile reused
// from disk cannot do that, so a device it does not list forces a recreate.
function lacksDevice(profile, target) {
  if (target.kind !== 'device' || profile.type === 'enterprise') return false;
  return !profile.devices.some((u) => devices.normUdid(u) === devices.normUdid(target.udid));
}

async function provisionSignInstall(opts, deps = defaults) {
  const {
    ipaPath, outputPath, teamId, bundleId, target, removeExtensions = false, displayName = '',
    replace = false, trash, workRoot = os.tmpdir(), signal, onProgress = () => {},
    log = { info() {}, warn() {}, error() {}, tool() {} },
  } = opts;
  if (!target || !['device', 'simulator'].includes(target.kind)) {
    throw new AppError('NO_TARGET', 'Choose a target', 'Pick the device or simulator to install on.');
  }
  if (target.kind === 'device' && !target.udid) {
    throw new AppError('NO_UDID', 'Device UDID unknown', 'The device must be connected and trusted so its UDID can be registered in the profile.');
  }
  const stage = (name) => (p) => onProgress({ ...p, stage: name });
  const make = (forceReplace) => deps.createDummy({
    teamId, bundleId, replace: forceReplace, trash, workRoot, signal, log,
    deviceUdid: target.kind === 'device' ? target.udid : '',
    onProgress: stage('profile'),
  });

  log.info('[pipeline 1/3] Profile');
  let made = await make(replace);
  let all = (await deps.listProfiles()).profiles;
  let profile = all.find((p) => p.uuid === made.profileUuid);
  if (profile && made.reused && lacksDevice(profile, target)) {
    log.info('Profile does not list this device; asking Xcode to recreate it');
    made = await make(true);
    all = (await deps.listProfiles()).profiles;
    profile = all.find((p) => p.uuid === made.profileUuid);
  }
  if (!profile) throw new AppError('DUMMY_NO_PROFILE', 'Profile not found after creation', 'Rescan profiles and retry.', made.profileUuid);
  const identity = (await deps.listIdentities()).find((i) => i.sha1 === made.identitySha1);

  log.info('[pipeline 2/3] Sign');
  const signed = await deps.signIpa({
    ipaPath, outputPath, identity, profile, newBundleId: bundleId, displayName, removeExtensions,
    workRoot, signal, onProgress: stage('sign'), log,
  });

  log.info('[pipeline 3/3] Install');
  onProgress({ stage: 'install', status: 'running', percent: 0, message: `Installing on ${target.label || target.name}` });
  const app = await deps.inspectIpa(outputPath, { workRoot });
  const embedded = await deps.embeddedProfile(outputPath, app.appDirName);
  const installed = await deps.installIpa({ target, ipaPath: outputPath, app, profile: embedded, signal, log, workRoot });
  onProgress({ stage: 'install', status: 'done', percent: 100, message: 'Installed' });
  return { profile: made, signed, installed };
}

module.exports = { provisionSignInstall, lacksDevice };
