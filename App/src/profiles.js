'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { X509Certificate } = require('node:crypto');
const plist = require('./plist');
const { run } = require('./exec');
const { AppError } = require('./errors');

const EXPIRING_SOON_DAYS = 14;

function profileDirs(home = os.homedir()) {
  return [
    path.join(home, 'Library', 'Developer', 'Xcode', 'UserData', 'Provisioning Profiles'),
    path.join(home, 'Library', 'MobileDevice', 'Provisioning Profiles'),
  ];
}

// Profiles the user imports land in the classic folder, which every tool reads.
function importDir(home = os.homedir()) {
  return profileDirs(home)[1];
}

async function decodeProfile(file) {
  const res = await run('security', ['cms', '-D', '-i', file]);
  if (res.code !== 0 || !res.stdout.includes('<plist')) {
    throw new AppError(
      'PROFILE_INVALID',
      'Provisioning profile is invalid',
      'The file could not be decoded as a .mobileprovision. Download it again from the Apple Developer portal.',
      (res.stderr || '').trim().slice(0, 600),
    );
  }
  return plist.parse(res.stdout);
}

function certFingerprints(raw) {
  const out = [];
  for (const der of raw.DeveloperCertificates || []) {
    try {
      out.push(new X509Certificate(der).fingerprint.replace(/:/g, '').toUpperCase());
    } catch {
      // A certificate we cannot parse simply cannot be matched.
    }
  }
  return out;
}

function profileType(raw) {
  if (raw.ProvisionsAllDevices) return 'enterprise';
  if (Array.isArray(raw.ProvisionedDevices)) {
    return raw.Entitlements && raw.Entitlements['get-task-allow'] ? 'development' : 'ad-hoc';
  }
  return 'app-store';
}

// Pure: turns a decoded profile payload into the shape the rest of the app uses.
function summarize(raw, { file = '', now = Date.now() } = {}) {
  const ents = raw.Entitlements || {};
  const appId = ents['application-identifier'] || '';
  const teamId = (raw.TeamIdentifier && raw.TeamIdentifier[0]) || appId.split('.')[0] || '';
  const bundlePattern = teamId && appId.startsWith(`${teamId}.`) ? appId.slice(teamId.length + 1) : appId;
  const expiresAt = raw.ExpirationDate instanceof Date ? raw.ExpirationDate : null;
  const expired = expiresAt ? expiresAt.getTime() <= now : true;
  const daysLeft = expiresAt ? Math.floor((expiresAt.getTime() - now) / 86400000) : -1;
  return {
    uuid: raw.UUID || '',
    name: raw.Name || path.basename(file),
    teamId,
    teamName: raw.TeamName || '',
    bundlePattern,
    type: profileType(raw),
    platform: raw.Platform || [],
    devices: Array.isArray(raw.ProvisionedDevices) ? raw.ProvisionedDevices : [],
    certSha1s: certFingerprints(raw),
    entitlements: ents,
    createdAt: raw.CreationDate instanceof Date ? raw.CreationDate : null,
    expiresAt,
    expired,
    daysLeft,
    state: expired ? 'expired' : daysLeft <= EXPIRING_SOON_DAYS ? 'expiring' : 'valid',
    path: file,
  };
}

function matchesBundleId(profile, bundleId) {
  const p = profile.bundlePattern;
  if (!p || !bundleId) return false;
  if (p === '*') return true;
  if (p.endsWith('*')) return bundleId.startsWith(p.slice(0, -1));
  return p === bundleId;
}

async function readProfile(file, now) {
  return summarize(await decodeProfile(file), { file, now });
}

// Scans the known profile folders. Unreadable files are reported, not fatal.
async function listProfiles({ dirs = profileDirs(), now = Date.now() } = {}) {
  const byUuid = new Map();
  const unreadable = [];
  for (const dir of dirs) {
    let names;
    try {
      names = fs.readdirSync(dir).filter((n) => n.endsWith('.mobileprovision') || n.endsWith('.provisionprofile'));
    } catch {
      continue;
    }
    for (const name of names) {
      const file = path.join(dir, name);
      try {
        const p = await readProfile(file, now);
        const prev = byUuid.get(p.uuid || file);
        if (!prev || (p.expiresAt && prev.expiresAt && p.expiresAt > prev.expiresAt)) byUuid.set(p.uuid || file, p);
      } catch (err) {
        unreadable.push({ file, reason: err.title || err.message });
      }
    }
  }
  const profiles = [...byUuid.values()].sort((a, b) => {
    if (a.expired !== b.expired) return a.expired ? 1 : -1;
    return a.name.localeCompare(b.name);
  });
  return { profiles, unreadable, dirs };
}

const UUID_RE = /^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$/;

// Validates a user-chosen file, then stores it where Xcode and codesign look.
async function importProfile(src, { dest = importDir(), now = Date.now() } = {}) {
  const profile = await readProfile(src, now);
  // The UUID names the stored file, so it must be a real UUID, not a path.
  if (!UUID_RE.test(profile.uuid)) {
    throw new AppError('PROFILE_INVALID', 'Provisioning profile is invalid', 'The file has no valid UUID. Download it again from the Apple Developer portal.', profile.uuid);
  }
  if (profile.expired) {
    throw new AppError(
      'PROFILE_EXPIRED',
      'Provisioning profile expired',
      'This profile is past its expiration date. Regenerate it in the Apple Developer portal and import the new file.',
      `${profile.name} expired ${profile.expiresAt ? profile.expiresAt.toISOString() : ''}`,
    );
  }
  fs.mkdirSync(dest, { recursive: true });
  const target = path.join(dest, `${profile.uuid}.mobileprovision`);
  fs.copyFileSync(src, target);
  return { ...profile, path: target };
}

// Removes every stored copy of a profile. Only files inside the known profile folders
// are touched. `trash` (for example shell.trashItem) keeps the removal recoverable.
async function deleteProfile(uuid, { dirs = profileDirs(), trash } = {}) {
  if (!UUID_RE.test(uuid || '')) {
    throw new AppError('PROFILE_INVALID', 'Provisioning profile is invalid', 'The profile has no valid UUID, so it cannot be located.', String(uuid));
  }
  const removed = [];
  for (const dir of dirs) {
    let names;
    try {
      names = fs.readdirSync(dir).filter((n) => n.endsWith('.mobileprovision') || n.endsWith('.provisionprofile'));
    } catch {
      continue;
    }
    for (const name of names) {
      const file = path.join(dir, name);
      let match = name.toLowerCase().startsWith(uuid.toLowerCase());
      if (!match) {
        try { match = (await readProfile(file)).uuid.toLowerCase() === uuid.toLowerCase(); } catch { match = false; }
      }
      if (!match) continue;
      if (trash) await trash(file);
      else fs.rmSync(file, { force: true });
      removed.push(file);
    }
  }
  return removed;
}

module.exports = {
  EXPIRING_SOON_DAYS,
  deleteProfile,
  profileDirs,
  importDir,
  decodeProfile,
  summarize,
  matchesBundleId,
  listProfiles,
  importProfile,
  readProfile,
};
