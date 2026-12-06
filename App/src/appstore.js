'use strict';
// Engine side of App Store access. The protocol lives in the Go helper
// (helper/, built on ipatool's pkg/appstore); this module spawns it, speaks
// newline-delimited JSON, and turns its error codes into guidance.
// Sessions are sealed by the helper with a key that only the caller holds.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { AppError } = require('./errors');
const { cancelled } = require('./exec');

const GUIDANCE = {
  AUTH_CODE_REQUIRED: ['Enter the 6-digit code', 'Apple sent a verification code to your trusted devices. Enter it and sign in again.'],
  SESSION_EXPIRED: ['Sign in again', 'The store session expired and could not be renewed. Sign in again.'],
  LICENSE_REQUIRED: ['App not owned', 'This account has no licence for the app. Only free apps can be obtained here.'],
  APP_NOT_FOUND: ['App not found', 'No app with that bundle ID in this account\'s store region.'],
  SUBSCRIPTION_REQUIRED: ['Subscription required', 'The store lists this app as a subscription.'],
  TEMPORARILY_UNAVAILABLE: ['Store unavailable', 'Apple reports the item as temporarily unavailable. Try again later.'],
  NOT_SIGNED_IN: ['Not signed in', 'Sign in to the App Store first.'],
  INIT_FAILED: ['Session store could not open', 'The encrypted session files could not be read with the stored key. Sign out to reset them.'],
};

function toAppError(e) {
  const g = GUIDANCE[e.code];
  if (e.code === 'CANCELLED') return cancelled();
  return new AppError(e.code || 'STORE_ERROR', g ? g[0] : 'App Store request failed', g ? g[1] : 'Open the Activity log for details.', e.message);
}

// The session key is random, kept only as safeStorage ciphertext, and never
// stored in the clear. Without OS-backed encryption the feature stays off.
// Uses safeStorage's async API; the sync methods (encryptString, decryptString,
// isEncryptionAvailable) are deprecated in this Electron version.
const HEX32 = /^[0-9a-f]{64}$/;

async function loadSessionKey({ dir, safeStorage, log = { warn() {} } }) {
  if (!safeStorage || !(await safeStorage.isAsyncEncryptionAvailable())) {
    throw new AppError('NO_SECURE_STORAGE', 'Secure storage unavailable', 'The system keychain is not available, so sessions cannot be stored safely. Sign in to your Mac account and restart the app.');
  }
  const file = path.join(dir, 'session.key');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (fs.existsSync(file)) {
    let plainText = '';
    let shouldReEncrypt = false;
    try {
      ({ plainText, shouldReEncrypt } = await safeStorage.decryptStringAsync(fs.readFileSync(file)));
    } catch { /* corrupt or foreign ciphertext: fall through to regenerate */ }
    if (HEX32.test(plainText)) {
      // A key rotation or a new, stronger encryption level asks for a rewrite
      // with the same plaintext key, not a new one: the sealed session files
      // were encrypted with that key and must not be invalidated by this step.
      if (shouldReEncrypt) fs.writeFileSync(file, await safeStorage.encryptStringAsync(plainText), { mode: 0o600 });
      return plainText;
    }
    // Not a 32-byte hex key: an incompatible Electron/OS encryption change, or a
    // corrupted file. Losing this wrapper key only means the sealed session
    // underneath becomes unreadable (a fresh sign-in is needed), never a leak,
    // so regenerating instead of crashing is the safe self-heal here. The
    // sealed files below were encrypted with the key being replaced, so they
    // must go with it: left in place, every future init would fail the same
    // way forever ("cipher: message authentication failed") against the new key.
    for (const f of ['session.enc', 'cookies.enc']) fs.rmSync(path.join(dir, f), { force: true });
    log.warn('App Store session key could not be read back; a new one has been generated. Sign in again.');
  }
  const key = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(file, await safeStorage.encryptStringAsync(key), { mode: 0o600 });
  return key;
}

class AppStoreClient {
  constructor({ helperPath, stateDir, key, log = { info() {}, warn() {}, error() {} } }) {
    this.helperPath = helperPath;
    this.stateDir = stateDir;
    this.key = key;
    this.log = log;
    this.nextId = 1;
    this.pending = new Map();
    this.child = null;
    this.ready = null;
  }

  start() {
    if (this.ready) return this.ready;
    if (!fs.existsSync(this.helperPath)) {
      return Promise.reject(new AppError('HELPER_MISSING', 'App Store helper is not built', 'Run scripts/build-helper.sh in the app folder (needs Go).', this.helperPath));
    }
    this.child = spawn(this.helperPath, [], { stdio: ['pipe', 'pipe', 'pipe'] });
    let buf = '';
    this.child.stdout.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i);
        buf = buf.slice(i + 1);
        if (line.trim()) this.onLine(line);
      }
    });
    // The helper writes nothing secret to stderr; keep it for the log only.
    this.child.stderr.on('data', (c) => this.log.warn(`[appstore] ${c.toString('utf8').trim().slice(0, 300)}`));
    this.child.on('exit', () => {
      for (const p of this.pending.values()) p.reject(new AppError('HELPER_EXITED', 'App Store helper stopped', 'Retry the action.'));
      this.pending.clear();
      this.child = null;
      this.ready = null;
    });
    this.ready = this.call('init', { stateDir: this.stateDir, key: this.key });
    return this.ready;
  }

  onLine(line) {
    let m;
    try { m = JSON.parse(line); } catch { return; }
    const p = this.pending.get(m.id);
    if (!p) return;
    if (m.event === 'progress') { if (p.onEvent) p.onEvent(m.data); return; }
    this.pending.delete(m.id);
    if (m.ok) p.resolve(m.data);
    else p.reject(toAppError(m.error || {}));
  }

  call(cmd, args = {}, { onEvent, signal } = {}) {
    if (!this.child) return Promise.reject(new AppError('HELPER_EXITED', 'App Store helper is not running', 'Retry the action.'));
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      if (signal && signal.aborted) return reject(cancelled());
      this.pending.set(id, { resolve, reject, onEvent });
      if (signal) signal.addEventListener('abort', () => this.child && this.child.stdin.write(`${JSON.stringify({ cmd: 'cancel', id })}\n`), { once: true });
      this.child.stdin.write(`${JSON.stringify({ id, cmd, ...args })}\n`);
    });
  }

  async request(cmd, args, opts) {
    await this.start();
    return this.call(cmd, args, opts);
  }

  close() { if (this.child) this.child.kill('SIGTERM'); }
}

const clean = (s, max = 200) => String(s || '').trim().slice(0, max);

// Thin, validated surface for the main process.
function createAppStore(opts) {
  const c = new AppStoreClient(opts);
  return {
    status: () => c.request('status'),
    login: ({ email, password, code }) => {
      if (!/^[^\s@]+@[^\s@]+$/.test(clean(email))) throw new AppError('EMAIL_INVALID', 'Enter your Apple ID e-mail', 'Use the e-mail address of the Apple ID.');
      if (!password) throw new AppError('PASSWORD_MISSING', 'Enter the password', 'The password is sent to Apple and kept only in the encrypted session.');
      return c.request('login', { email: clean(email), password, code: clean(code, 12) });
    },
    logout: () => c.request('logout'),
    search: ({ term, limit }) => {
      if (!clean(term)) throw new AppError('TERM_MISSING', 'Enter a search term', 'Type an app name.');
      return c.request('search', { term: clean(term), limit });
    },
    versions: ({ bundleId }) => c.request('versions', { bundleId: clean(bundleId) }),
    download: ({ bundleId, versionId = '', out }, o) => {
      if (!/^[A-Za-z0-9.-]{3,155}$/.test(bundleId || '')) throw new AppError('BUNDLE_ID_INVALID', 'Bundle ID is not valid', 'Pick an app from the search results.', bundleId);
      return c.request('download', { bundleId, versionId: clean(versionId, 32), out }, o);
    },
    close: () => c.close(),
  };
}

module.exports = { createAppStore, loadSessionKey, AppStoreClient, toAppError };
