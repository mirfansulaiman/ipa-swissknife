'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { run, runOk } = require('./exec');
const { AppError, fail } = require('./errors');
const ipa = require('./ipa');

const normUdid = (s) => String(s || '').replace(/-/g, '').toLowerCase();

function versionAtLeast(have, need) {
  if (!need) return true;
  const a = String(have || '0').split('.').map((n) => parseInt(n, 10) || 0);
  const b = String(need).split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(a.length, b.length); i += 1) {
    const x = a[i] || 0;
    const y = b[i] || 0;
    if (x !== y) return x > y;
  }
  return true;
}

async function listSimulators() {
  const res = await run('xcrun', ['simctl', 'list', 'devices', 'available', '-j']);
  if (res.code !== 0) throw fail(res.stderr || 'simctl failed');
  const data = JSON.parse(res.stdout);
  const out = [];
  for (const [runtime, devices] of Object.entries(data.devices || {})) {
    const m = /iOS-(\d+)-(\d+)/.exec(runtime);
    if (!m) continue;
    for (const d of devices) {
      out.push({ kind: 'simulator', id: d.udid, name: d.name, os: `${m[1]}.${m[2]}`, state: d.state, label: `${d.name} (iOS ${m[1]}.${m[2]})` });
    }
  }
  return out.sort((a, b) => Number(b.state === 'Booted') - Number(a.state === 'Booted') || a.label.localeCompare(b.label));
}

async function listDevices({ workRoot = os.tmpdir() } = {}) {
  const tmp = fs.mkdtempSync(path.join(workRoot, 'devicectl-'));
  const jsonFile = path.join(tmp, 'devices.json');
  try {
    const res = await run('xcrun', ['devicectl', 'list', 'devices', '--json-output', jsonFile], { timeoutMs: 30000 });
    if (res.code !== 0 || !fs.existsSync(jsonFile)) throw fail(res.stderr || 'devicectl failed');
    const data = JSON.parse(fs.readFileSync(jsonFile, 'utf8'));
    return ((data.result && data.result.devices) || []).map((d) => {
      const hw = d.hardwareProperties || {};
      const dp = d.deviceProperties || {};
      const cp = d.connectionProperties || {};
      return {
        kind: 'device',
        id: d.identifier,
        udid: hw.udid || '',
        name: dp.name || hw.marketingName || 'iOS device',
        os: dp.osVersionNumber || '',
        connected: cp.tunnelState === 'connected' || cp.transportType === 'wired',
        paired: cp.pairingState === 'paired',
        platform: hw.platform || '',
        label: `${dp.name || hw.marketingName || 'iOS device'} (iOS ${dp.osVersionNumber || '?'})`,
      };
    }).filter((d) => !d.platform || d.platform === 'iOS');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

// Pure: every condition that can be known before the install runs.
function evaluatePreInstall({ target, app, profile, now = Date.now() }) {
  const checks = [];
  const add = (id, label, status, detail) => checks.push({ id, label, status, detail: detail || '' });

  if (target.kind === 'simulator') {
    if (app.platform === 'IOSSIMULATOR') add('platform', 'Build targets the simulator', 'pass');
    else add('platform', 'Build targets the simulator', 'fail', `The binary is built for ${app.platform || 'an unknown platform'}. A device .ipa cannot run on a simulator. Rebuild with -sdk iphonesimulator, or install on a real device.`);
    if (!app.archs.length || app.archs.includes('arm64') || app.archs.includes('x86_64')) add('arch', 'Architecture matches', 'pass', app.archs.join(', '));
    else add('arch', 'Architecture matches', 'fail', app.archs.join(', '));
    add('target', 'Simulator is available', 'pass', target.state === 'Booted' ? 'Running' : 'Will be started');
  } else {
    if (app.platform === 'IOSSIMULATOR') add('platform', 'Build targets a device', 'fail', 'The binary is a simulator build. Real devices need an iphoneos build.');
    else add('platform', 'Build targets a device', 'pass');
    if (!target.connected) add('target', 'Device is connected', 'fail', 'Connect the device by cable, unlock it, and refresh the list.');
    else add('target', 'Device is connected', 'pass');
    if (!target.paired) add('paired', 'Device trusts this Mac', 'fail', 'Tap Trust on the device, then refresh.');
    else add('paired', 'Device trusts this Mac', 'pass');
    if (!profile) {
      add('profile', 'App is signed', 'fail', 'This .ipa has no embedded provisioning profile, so a device will refuse it. Sign it first.');
    } else {
      if (profile.expired || (profile.expiresAt && profile.expiresAt.getTime() <= now)) add('profile', 'Profile is valid', 'fail', 'The profile used to sign has expired.');
      else add('profile', 'Profile is valid', 'pass');
      if (profile.type === 'app-store') {
        add('udid', 'Device allowed by profile', 'fail', 'An App Store profile cannot install on a device directly. Sign with a development or ad-hoc profile.');
      } else if (profile.type === 'enterprise') {
        add('udid', 'Device allowed by profile', 'pass', 'Enterprise profile covers all devices');
      } else if (profile.devices.some((u) => normUdid(u) === normUdid(target.udid))) {
        add('udid', 'Device allowed by profile', 'pass');
      } else {
        add('udid', 'Device allowed by profile', 'fail', `UDID ${target.udid || 'unknown'} is not in the profile. Add it in the Apple Developer portal and sign again.`);
      }
    }
  }
  if (versionAtLeast(target.os, app.minOS)) add('os', 'OS version is supported', 'pass', `Needs iOS ${app.minOS || 'any'}, target has ${target.os || 'unknown'}`);
  else add('os', 'OS version is supported', 'fail', `The app needs iOS ${app.minOS}, the target runs ${target.os}.`);

  return { ok: checks.every((c) => c.status !== 'fail'), checks };
}

async function ensureBooted(target, { signal, log }) {
  if (target.state === 'Booted') return;
  log.info(`Booting simulator ${target.name}`);
  const res = await run('xcrun', ['simctl', 'boot', target.id], { signal });
  if (res.code !== 0 && !/current state: Booted/i.test(res.stderr)) throw fail(res.stderr);
  await runOk('xcrun', ['simctl', 'bootstatus', target.id, '-b'], { signal, timeoutMs: 180000 });
}

async function verifyInstalled(target, bundleId, { signal, workRoot = os.tmpdir() }) {
  if (target.kind === 'simulator') {
    const r = await run('xcrun', ['simctl', 'get_app_container', target.id, bundleId, 'app'], { signal });
    return r.code === 0 ? { ok: true, detail: r.stdout.trim() } : { ok: false, detail: r.stderr.trim() };
  }
  const tmp = fs.mkdtempSync(path.join(workRoot, 'devicectl-'));
  try {
    const out = path.join(tmp, 'apps.json');
    const r = await run('xcrun', ['devicectl', 'device', 'info', 'apps', '--device', target.id, '--include-all-apps', '--json-output', out], { signal, timeoutMs: 60000 });
    if (r.code !== 0 || !fs.existsSync(out)) return { ok: false, detail: r.stderr.trim() || 'Could not list apps on the device.' };
    const apps = (JSON.parse(fs.readFileSync(out, 'utf8')).result || {}).apps || [];
    const hit = apps.find((a) => a.bundleIdentifier === bundleId);
    return hit ? { ok: true, detail: `${hit.name || bundleId} ${hit.version || ''}`.trim() } : { ok: false, detail: `${bundleId} is not in the device app list.` };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

// Runs pre-checks, installs, then confirms the app is really present.
async function installIpa({ target, ipaPath, app, profile, signal, log, workRoot = os.tmpdir() }) {
  const pre = evaluatePreInstall({ target, app, profile });
  pre.checks.forEach((c) => log.info(`Check ${c.label}: ${c.status}${c.detail ? ` (${c.detail})` : ''}`));
  if (!pre.ok) {
    const bad = pre.checks.find((c) => c.status === 'fail');
    const known = fail(bad.detail);
    throw new AppError(known.code === 'UNKNOWN' ? 'PRECHECK_FAILED' : known.code, bad.label, bad.detail, pre.checks.filter((c) => c.status === 'fail').map((c) => c.detail).join('\n'));
  }

  if (target.kind === 'simulator') {
    await ensureBooted(target, { signal, log });
    const tmp = fs.mkdtempSync(path.join(workRoot, 'ipa-install-'));
    try {
      const appPath = await ipa.extractIpa(ipaPath, tmp, { signal });
      await runOk('xcrun', ['simctl', 'install', target.id, appPath], { signal, onLine: (l) => log.tool(l) });
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  } else {
    await runOk('xcrun', ['devicectl', 'device', 'install', 'app', '--device', target.id, ipaPath], { signal, timeoutMs: 300000, onLine: (l) => log.tool(l) });
  }

  const post = await verifyInstalled(target, app.bundleId, { signal, workRoot });
  log.info(`Post-install check: ${post.ok ? 'app present' : 'app missing'} ${post.detail}`);
  if (!post.ok) {
    throw new AppError('POST_CHECK_FAILED', 'Install finished but the app was not found', 'The tool reported success, yet the app is not on the target. Open the log, then retry.', post.detail);
  }
  return { pre, post };
}

module.exports = { listSimulators, listDevices, evaluatePreInstall, installIpa, versionAtLeast, normUdid };
