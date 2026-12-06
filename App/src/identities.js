'use strict';
const { X509Certificate } = require('node:crypto');
const { run } = require('./exec');

const LINE = /^\s*\d+\)\s+([0-9A-F]{40})\s+"(.+?)"(?:\s+\((.+)\))?\s*$/;

// Pure: parses `security find-identity -p codesigning` output.
function parseIdentities(text) {
  const out = [];
  const seen = new Set();
  for (const line of String(text).split('\n')) {
    const m = LINE.exec(line);
    if (!m || seen.has(m[1])) continue;
    seen.add(m[1]);
    const team = /\(([A-Z0-9]{10})\)\s*$/.exec(m[2]);
    out.push({ sha1: m[1], name: m[2], teamId: team ? team[1] : '', problem: m[3] || '' });
  }
  return out;
}

function pemBlocks(text) {
  return String(text).match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
}

async function expiryFor(name, sha1) {
  const res = await run('security', ['find-certificate', '-a', '-c', name, '-p']);
  if (res.code !== 0) return null;
  for (const pem of pemBlocks(res.stdout)) {
    try {
      const cert = new X509Certificate(pem);
      if (cert.fingerprint.replace(/:/g, '').toUpperCase() === sha1) return new Date(cert.validTo);
    } catch {
      // Skip certificates Node cannot parse.
    }
  }
  return null;
}

async function listIdentities({ now = Date.now() } = {}) {
  const res = await run('security', ['find-identity', '-p', 'codesigning']);
  if (res.code !== 0) return [];
  const identities = parseIdentities(res.stdout);
  for (const id of identities) {
    id.expiresAt = await expiryFor(id.name, id.sha1);
    id.expired = /EXPIRED/i.test(id.problem) || (id.expiresAt ? id.expiresAt.getTime() <= now : false);
    id.valid = !id.problem && !id.expired;
    id.kind = /^Apple Distribution|^iPhone Distribution/.test(id.name) ? 'distribution' : /Development/.test(id.name) ? 'development' : 'other';
  }
  return identities.sort((a, b) => Number(b.valid) - Number(a.valid) || a.name.localeCompare(b.name));
}

// Profiles list the certificates they were built for; only those can sign for them.
function identityMatchesProfile(identity, profile) {
  return profile.certSha1s.includes(identity.sha1);
}

// Deletes the certificate AND its private key from the login keychain. This cannot be undone,
// and it does not revoke the certificate at Apple. Callers must confirm with the user first.
async function deleteIdentity(sha1, { runner = run, keychain = `${require('node:os').homedir()}/Library/Keychains/login.keychain-db` } = {}) {
  const { AppError, fail } = require('./errors');
  if (!/^[0-9A-F]{40}$/.test(sha1 || '')) {
    throw new AppError('NO_IDENTITY', 'Signing identity not found', 'Pick a certificate from the list.', String(sha1));
  }
  const res = await runner('security', ['delete-identity', '-Z', sha1, keychain]);
  if (res.code !== 0) throw fail(`${res.stderr || res.stdout}`.trim() || 'could not find identity');
  return { sha1 };
}

module.exports = { parseIdentities, listIdentities, identityMatchesProfile, deleteIdentity };
