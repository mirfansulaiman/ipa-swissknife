'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const plist = require('./plist');
const ipa = require('./ipa');
const { run, runOk, cancelled } = require('./exec');
const { AppError } = require('./errors');
const { matchesBundleId } = require('./profiles');

const STEPS = [
  'Check input file',
  'Check signing assets',
  'Extract app',
  'Inspect app',
  'Prepare app',
  'Sign components',
  'Sign app',
  'Verify signature',
  'Package .ipa',
];

const PLIST_BUDDY = '/usr/libexec/PlistBuddy';

// Entitlements come from the profile, with wildcard App IDs made concrete.
function buildEntitlements(profile, bundleId) {
  const team = profile.teamId;
  const ents = { ...profile.entitlements };
  ents['application-identifier'] = `${team}.${bundleId}`;
  if (Array.isArray(ents['keychain-access-groups'])) {
    ents['keychain-access-groups'] = ents['keychain-access-groups'].map((g) => (g.endsWith('*') ? `${team}.${bundleId}` : g));
  }
  return ents;
}

// Nested code must be signed before the code that contains it: deepest first.
function collectSignables(appPath) {
  const found = [];
  const visit = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (entry.name === '_CodeSignature') continue;
        if (/\.(framework|appex|xpc|app)$/.test(entry.name)) found.push({ full, kind: path.extname(entry.name).slice(1) });
        visit(full);
      } else if (entry.name.endsWith('.dylib')) {
        found.push({ full, kind: 'dylib' });
      }
    }
  };
  visit(appPath);
  return found.sort((a, b) => b.full.split(path.sep).length - a.full.split(path.sep).length);
}

async function plistBuddy(file, command, opts) {
  return run(PLIST_BUDDY, ['-c', command, file], opts);
}

async function setPlistValue(file, key, value, opts) {
  const set = await plistBuddy(file, `Set :${key} ${value}`, opts);
  if (set.code !== 0) await runOk(PLIST_BUDDY, ['-c', `Add :${key} string ${value}`, file], opts);
}

function freeBytes(dir) {
  try {
    const s = fs.statfsSync(dir);
    return Number(s.bavail) * Number(s.bsize);
  } catch {
    return Infinity;
  }
}

// Pure: the checks that can run before touching the archive.
function preflight({ identity, profile, now = Date.now(), platform = process.platform }) {
  if (platform !== 'darwin') {
    throw new AppError('NOT_MACOS', 'Signing needs macOS', 'codesign, security and xcrun only exist on macOS. Run this app on a Mac with Xcode command line tools.');
  }
  if (!profile) {
    throw new AppError('NO_PROFILE', 'No provisioning profile selected', 'Pick a profile, or open the profile guide to create and import one.');
  }
  if (!identity) {
    throw new AppError('NO_IDENTITY', 'Signing identity not found', 'Pick a signing certificate. If none are listed, create one in Xcode (Settings > Accounts > Manage Certificates).');
  }
  if (profile.expired || (profile.expiresAt && profile.expiresAt.getTime() <= now)) {
    throw new AppError('PROFILE_EXPIRED', 'Provisioning profile expired', 'Open the profile guide, regenerate the profile in the Apple Developer portal and import the new file.', `${profile.name} expired ${profile.expiresAt ? profile.expiresAt.toISOString() : ''}`);
  }
  const adhoc = identity.sha1 === '-';
  if (!adhoc && (identity.expired || (identity.expiresAt && identity.expiresAt.getTime() <= now))) {
    throw new AppError('CERT_EXPIRED', 'Signing certificate expired', 'Create a new certificate in Xcode (Settings > Accounts > Manage Certificates), then regenerate the provisioning profile with it.', identity.name);
  }
  if (!adhoc && identity.problem) {
    throw new AppError('NO_IDENTITY', 'Signing identity is not usable', 'Keychain reports a problem with this certificate. Reinstall it, or pick another one.', `${identity.name}: ${identity.problem}`);
  }
  if (!adhoc && profile.certSha1s.length && !profile.certSha1s.includes(identity.sha1)) {
    throw new AppError('CERT_NOT_IN_PROFILE', 'Certificate is not part of this profile', 'Choose a profile that was created with this certificate, or regenerate the profile and include it.', identity.name);
  }
}

async function signIpa(opts) {
  const {
    ipaPath,
    outputPath,
    identity,
    profile,
    newBundleId,
    displayName,
    removeExtensions = false,
    workRoot = os.tmpdir(),
    signal,
    onProgress = () => {},
    log = { info() {}, warn() {}, error() {}, tool() {} },
    now = Date.now(),
  } = opts;

  const started = Date.now();
  const warnings = [];
  const total = STEPS.length;
  const checkCancel = () => { if (signal && signal.aborted) throw cancelled(); };
  const step = (index, message, fraction = 0) => {
    checkCancel();
    onProgress({ stepIndex: index, stepCount: total, step: STEPS[index], status: 'running', percent: Math.round(((index + fraction) / total) * 100), message: message || STEPS[index] });
    log.info(`[${index + 1}/${total}] ${message || STEPS[index]}`);
  };
  const toolLine = (line) => log.tool(line);
  const common = { signal, onLine: toolLine };

  let work;
  const partial = `${outputPath}.partial`;
  try {
    step(0);
    const validation = await ipa.validateIpa(ipaPath, { signal });
    log.info(`Archive OK: ${validation.entries.length} entries, app ${validation.appDirName}`);

    step(1);
    preflight({ identity, profile, now });
    const need = validation.size * 4;
    if (freeBytes(workRoot) < need) {
      throw new AppError('DISK_FULL', 'Not enough disk space', 'Free space on the volume used for the work folder (an .ipa expands to several times its size), then retry.', `Need about ${(need / 1e9).toFixed(1)} GB free in ${workRoot}`);
    }
    log.info(`Profile ${profile.name} (${profile.type}), expires in ${profile.daysLeft} days`);

    step(2);
    work = fs.mkdtempSync(path.join(workRoot, 'ipa-swissknife-'));
    const appPath = await ipa.extractIpa(ipaPath, path.join(work, 'x'), common);
    const staging = path.join(work, 'x');

    step(3);
    const original = await ipa.inspectApp(appPath);
    const bundleId = (newBundleId || '').trim() || original.bundleId;
    if (!/^[A-Za-z0-9.-]+$/.test(bundleId)) {
      throw new AppError('BUNDLE_ID_INVALID', 'Bundle ID is not valid', 'Use letters, digits, dots and hyphens only, for example com.example.app.', bundleId);
    }
    if (!matchesBundleId(profile, bundleId)) {
      throw new AppError('BUNDLE_ID_MISMATCH', 'Bundle ID does not match the profile', `The profile allows "${profile.bundlePattern}". Enter a new bundle ID that matches it, or choose another profile.`, `App bundle ID: ${bundleId}`);
    }
    if (original.platform === 'IOSSIMULATOR') warnings.push('This is a simulator build. A device profile will sign it, but it will not install on a real device.');
    log.info(`App ${original.name || path.basename(appPath)} ${original.version} (${original.bundleId}) platform ${original.platform || 'unknown'} archs ${original.archs.join(',') || 'unknown'}`);

    step(4);
    fs.rmSync(path.join(appPath, '_CodeSignature'), { recursive: true, force: true });
    fs.rmSync(path.join(appPath, 'embedded.mobileprovision'), { force: true });
    const infoFile = path.join(appPath, 'Info.plist');
    if (bundleId !== original.bundleId) {
      await setPlistValue(infoFile, 'CFBundleIdentifier', bundleId, common);
      log.info(`Bundle ID ${original.bundleId} -> ${bundleId}`);
    }
    if (displayName && displayName.trim()) {
      await setPlistValue(infoFile, 'CFBundleDisplayName', displayName.trim(), common);
      log.info(`Display name set to ${displayName.trim()}`);
    }

    const plugins = path.join(appPath, 'PlugIns');
    const watch = path.join(appPath, 'Watch');
    const extensionIds = new Map();
    if (removeExtensions) {
      if (fs.existsSync(plugins)) fs.rmSync(plugins, { recursive: true, force: true });
      if (fs.existsSync(watch)) fs.rmSync(watch, { recursive: true, force: true });
      if (original.extensions.length || original.hasWatch) warnings.push('App extensions and the Watch app were removed.');
    } else {
      if (original.hasWatch) {
        throw new AppError('WATCH_APP', 'App contains a Watch app', 'A Watch app needs its own profile. Tick "Remove app extensions" to sign without it.');
      }
      for (const ext of original.extensions) {
        const extPath = path.join(plugins, ext.dir);
        let extId = ext.bundleId;
        if (bundleId !== original.bundleId && extId.startsWith(`${original.bundleId}.`)) {
          extId = bundleId + extId.slice(original.bundleId.length);
          await setPlistValue(path.join(extPath, 'Info.plist'), 'CFBundleIdentifier', extId, common);
        }
        if (!matchesBundleId(profile, extId)) {
          throw new AppError('EXTENSION_MISMATCH', 'An app extension does not match the profile', `Extension ${ext.dir} (${extId}) is outside "${profile.bundlePattern}". Tick "Remove app extensions", or use a wildcard profile.`, extId);
        }
        fs.copyFileSync(profile.path, path.join(extPath, 'embedded.mobileprovision'));
        extensionIds.set(extPath, extId);
      }
    }
    fs.copyFileSync(profile.path, path.join(appPath, 'embedded.mobileprovision'));

    const writeEnts = (id, name) => {
      const file = path.join(work, name);
      fs.writeFileSync(file, plist.build(buildEntitlements(profile, id)));
      return file;
    };
    const mainEnts = writeEnts(bundleId, 'main.entitlements');

    const signables = collectSignables(appPath);
    step(5, `Sign ${signables.length} component${signables.length === 1 ? '' : 's'}`);
    const base = ['-f', '-s', identity.sha1, '--timestamp=none'];
    let done = 0;
    for (const item of signables) {
      checkCancel();
      const rel = path.relative(appPath, item.full);
      const args = [...base];
      if (extensionIds.has(item.full)) args.push('--entitlements', writeEnts(extensionIds.get(item.full), `ext-${done}.entitlements`));
      args.push(item.full);
      await runOk('codesign', args, common);
      done += 1;
      onProgress({ stepIndex: 5, stepCount: total, step: STEPS[5], status: 'running', percent: Math.round(((5 + done / Math.max(signables.length, 1)) / total) * 100), message: `Signed ${rel}` });
    }

    step(6);
    await runOk('codesign', [...base, '--entitlements', mainEnts, appPath], common);

    step(7);
    await runOk('codesign', ['--verify', '--deep', '--strict', '--verbose=2', appPath], common);
    const shown = await run('codesign', ['-d', '--entitlements', ':-', appPath], { signal });
    const effective = plist.parse(shown.stdout.slice(shown.stdout.indexOf('<?xml')) || '<plist><dict/></plist>');
    if (effective['application-identifier'] !== `${profile.teamId}.${bundleId}`) {
      throw new AppError('VERIFY_FAILED', 'Signature check failed', 'The signed app does not carry the expected application identifier. Open the log for the codesign output.', String(effective['application-identifier']));
    }

    step(8);
    fs.mkdirSync(path.dirname(outputPath), { recursive: true });
    await ipa.repack(staging, partial, { signal });
    fs.renameSync(partial, outputPath);

    const result = {
      outputPath,
      bundleId,
      displayName: (displayName && displayName.trim()) || original.name,
      version: original.version,
      platform: original.platform,
      minOS: original.minOS,
      profile: { name: profile.name, uuid: profile.uuid, type: profile.type, devices: profile.devices },
      warnings,
      durationMs: Date.now() - started,
    };
    onProgress({ stepIndex: total - 1, stepCount: total, step: STEPS[total - 1], status: 'done', percent: 100, message: 'Signed .ipa written' });
    log.info(`Done in ${(result.durationMs / 1000).toFixed(1)} s: ${outputPath}`);
    return result;
  } catch (err) {
    fs.rmSync(partial, { force: true });
    onProgress({ stepIndex: 0, stepCount: total, step: 'Failed', status: err.cancelled ? 'cancelled' : 'failed', percent: 0, message: err.message });
    throw err;
  } finally {
    if (work) fs.rmSync(work, { recursive: true, force: true });
  }
}

module.exports = { STEPS, signIpa, preflight, buildEntitlements, collectSignables };
