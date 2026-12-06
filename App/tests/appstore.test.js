'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createAppStore, loadSessionKey } = require('../src/appstore');
const { tmpDir } = require('./helpers');

// A stand-in helper that speaks the same JSON lines as helper/main.go.
const FAKE = `#!/usr/bin/env node
const rl = require('node:readline').createInterface({ input: process.stdin });
const out = (o) => process.stdout.write(JSON.stringify(o) + '\\n');
rl.on('line', (line) => {
  const r = JSON.parse(line);
  if (r.cmd === 'cancel') return;
  if (r.cmd === 'init') return out({ id: r.id, ok: true, data: { ready: true, key: r.key.length } });
  if (r.cmd === 'status') return out({ id: r.id, ok: true, data: { signedIn: false } });
  if (r.cmd === 'login') {
    if (!r.code) return out({ id: r.id, error: { code: 'AUTH_CODE_REQUIRED', message: 'auth code is required' } });
    return out({ id: r.id, ok: true, data: { signedIn: true, email: r.email } });
  }
  if (r.cmd === 'search') return out({ id: r.id, ok: true, data: [{ trackId: 1, bundleId: 'com.x.app', trackName: 'X' }] });
  if (r.cmd === 'download') {
    out({ id: r.id, event: 'progress', data: { percent: 50 } });
    return out({ id: r.id, ok: true, data: { path: r.out + '/x.ipa' } });
  }
  out({ id: r.id, error: { code: 'LICENSE_REQUIRED', message: 'license is required' } });
});
`;

function helper() {
  const dir = tmpDir('ipaswissknife-helper-');
  const file = path.join(dir, 'helper.js');
  fs.writeFileSync(file, FAKE, { mode: 0o755 });
  return { file, dir };
}

const key = 'ab'.repeat(32);

test('appstore: init, status and a 2FA login round trip over JSON lines', async () => {
  const h = helper();
  const s = createAppStore({ helperPath: h.file, stateDir: h.dir, key });
  try {
    assert.deepEqual(await s.status(), { signedIn: false });
    await assert.rejects(s.login({ email: 'a@b.co', password: 'pw' }), (e) => e.code === 'AUTH_CODE_REQUIRED' && /6-digit/.test(e.title));
    const ok = await s.login({ email: 'a@b.co', password: 'pw', code: '123456' });
    assert.equal(ok.signedIn, true);
  } finally { s.close(); }
});

test('appstore: search, progress events and store error codes', async () => {
  const h = helper();
  const s = createAppStore({ helperPath: h.file, stateDir: h.dir, key });
  try {
    assert.equal((await s.search({ term: 'x' }))[0].bundleId, 'com.x.app');
    const seen = [];
    const res = await s.download({ bundleId: 'com.x.app', out: '/w' }, { onEvent: (p) => seen.push(p.percent) });
    assert.equal(res.path, '/w/x.ipa');
    assert.deepEqual(seen, [50]);
    await assert.rejects(s.versions({ bundleId: 'com.x.app' }), (e) => e.code === 'LICENSE_REQUIRED' && /free apps/.test(e.hint));
  } finally { s.close(); }
});

test('appstore: input is validated before the helper is asked', async () => {
  const s = createAppStore({ helperPath: '/nonexistent', stateDir: '/x', key });
  assert.throws(() => s.login({ email: 'nope', password: 'x' }), (e) => e.code === 'EMAIL_INVALID');
  assert.throws(() => s.login({ email: 'a@b.co', password: '' }), (e) => e.code === 'PASSWORD_MISSING');
  assert.throws(() => s.search({ term: '  ' }), (e) => e.code === 'TERM_MISSING');
  assert.throws(() => s.download({ bundleId: 'x; rm -rf ~', out: '/w' }), (e) => e.code === 'BUNDLE_ID_INVALID');
  await assert.rejects(s.status(), (e) => e.code === 'HELPER_MISSING');
});

test('appstore: the session key is random, stable, and only stored as ciphertext', async () => {
  const dir = tmpDir('ipaswissknife-key-');
  const safeStorage = {
    isAsyncEncryptionAvailable: async () => true,
    encryptStringAsync: async (s) => Buffer.from(`ENC:${Buffer.from(s).toString('base64')}`),
    decryptStringAsync: async (b) => ({ plainText: Buffer.from(b.toString().slice(4), 'base64').toString(), shouldReEncrypt: false }),
  };
  const k1 = await loadSessionKey({ dir, safeStorage });
  assert.match(k1, /^[0-9a-f]{64}$/);
  assert.equal(await loadSessionKey({ dir, safeStorage }), k1, 'same key on the next start');
  assert.ok(!fs.readFileSync(path.join(dir, 'session.key'), 'utf8').includes(k1), 'key is never on disk in the clear');
});

test('appstore: a key rotation signal from the OS rewrites the file with the same key', async () => {
  const dir = tmpDir('ipaswissknife-key-');
  let encrypted = 0;
  const safeStorage = {
    isAsyncEncryptionAvailable: async () => true,
    encryptStringAsync: async (s) => { encrypted += 1; return Buffer.from(`ENC:${Buffer.from(s).toString('base64')}`); },
    decryptStringAsync: async (b) => ({ plainText: Buffer.from(b.toString().slice(4), 'base64').toString(), shouldReEncrypt: true }),
  };
  const k1 = await loadSessionKey({ dir, safeStorage });
  const k2 = await loadSessionKey({ dir, safeStorage });
  assert.equal(k2, k1, 'the sealed session files stay readable with the same key');
  assert.equal(encrypted, 2, 'the initial write, plus one rewrite when the second read signals rotation');
});

test('appstore: an unreadable or wrong-length key file is replaced instead of crashing', async () => {
  const dir = tmpDir('ipaswissknife-key-');
  const warnings = [];
  const safeStorage = {
    isAsyncEncryptionAvailable: async () => true,
    encryptStringAsync: async (s) => Buffer.from(`ENC:${Buffer.from(s).toString('base64')}`),
    decryptStringAsync: async (b) => ({ plainText: Buffer.from(b.toString().slice(4), 'base64').toString(), shouldReEncrypt: false }),
  };
  // Simulates an old sync-encrypted or otherwise incompatible blob: decryption
  // "succeeds" but the plaintext is not a 32-byte hex key.
  fs.writeFileSync(path.join(dir, 'session.key'), await safeStorage.encryptStringAsync('not-a-valid-key'), { mode: 0o600 });
  // Sealed session files from the key being replaced must not survive it:
  // left in place, they would fail to decrypt against the new key forever.
  fs.writeFileSync(path.join(dir, 'session.enc'), 'stale-ciphertext');
  fs.writeFileSync(path.join(dir, 'cookies.enc'), 'stale-ciphertext');
  const key = await loadSessionKey({ dir, safeStorage, log: { warn: (m) => warnings.push(m) } });
  assert.match(key, /^[0-9a-f]{64}$/);
  assert.equal(warnings.length, 1);
  assert.equal(fs.existsSync(path.join(dir, 'session.enc')), false);
  assert.equal(fs.existsSync(path.join(dir, 'cookies.enc')), false);
});

test('appstore: without OS encryption the feature refuses to store anything', async () => {
  const dir = tmpDir('ipaswissknife-key-');
  await assert.rejects(loadSessionKey({ dir, safeStorage: { isAsyncEncryptionAvailable: async () => false } }), (e) => e.code === 'NO_SECURE_STORAGE');
  assert.equal(fs.existsSync(path.join(dir, 'session.key')), false);
});
