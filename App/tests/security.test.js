'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const { isTrustedSender } = require('../src/ipcGuard');
const { maskEmail } = require('../src/logger');
const fs = require('node:fs');
const os = require('node:os');
const plist = require('../src/plist');
const ipa = require('../src/ipa');
const explorer = require('../src/explorer');

const page = path.join(__dirname, '..', 'renderer', 'index.html');
const pageUrl = pathToFileURL(page).href;

test('ipcGuard: should_accept_the_bundled_renderer_page', () => {
  // Arrange
  const frame = { url: pageUrl };
  // Act
  const ok = isTrustedSender(frame, page);
  // Assert
  assert.equal(ok, true);
});

test('ipcGuard: should_accept_the_page_with_a_hash_or_query', () => {
  assert.equal(isTrustedSender({ url: `${pageUrl}#install` }, page), true);
  assert.equal(isTrustedSender({ url: `${pageUrl}?x=1` }, page), true);
});

test('ipcGuard: should_reject_a_remote_origin', () => {
  assert.equal(isTrustedSender({ url: 'https://evil.example/index.html' }, page), false);
});

test('ipcGuard: should_reject_another_local_file', () => {
  const other = pathToFileURL(path.join(__dirname, 'evil.html')).href;
  assert.equal(isTrustedSender({ url: other }, page), false);
});

test('ipcGuard: should_reject_a_missing_or_malformed_frame', () => {
  assert.equal(isTrustedSender(null, page), false);
  assert.equal(isTrustedSender({}, page), false);
  assert.equal(isTrustedSender({ url: 'not a url' }, page), false);
});

test('logger: maskEmail should_keep_first_letter_and_domain_only', () => {
  assert.equal(maskEmail('jane.doe@example.com'), 'j***@example.com');
});

test('logger: maskEmail should_mask_a_one_letter_local_part', () => {
  assert.equal(maskEmail('a@example.com'), '*@example.com');
});

test('logger: maskEmail should_fully_mask_input_that_is_not_an_email', () => {
  assert.equal(maskEmail('no-at-sign'), '***');
  assert.equal(maskEmail(''), '***');
  assert.equal(maskEmail(undefined), '***');
});

test('should_ignore_a_CFBundleExecutable_that_points_outside_the_app', async () => {
  // Arrange
  const app = fs.mkdtempSync(path.join(os.tmpdir(), 'ipaswissknife-exe-'));
  const cases = ['../../../etc/passwd', '/etc/passwd', '..', 'sub/../../x'];
  for (const exe of cases) {
    fs.writeFileSync(path.join(app, 'Info.plist'), plist.build({ CFBundleIdentifier: 'com.example.app', CFBundleExecutable: exe }));
    // Act
    const info = await ipa.inspectApp(app);
    // Assert
    assert.equal(info.executable, '', `${exe} is not a file name inside the app`);
  }
});

test('should_preview_a_huge_file_without_reading_it_into_memory', async () => {
  // Arrange: a sparse 3 GB file costs no disk, but reading it whole would throw
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ipaswissknife-big-'));
  const fd = fs.openSync(path.join(root, 'huge.bin'), 'w');
  fs.ftruncateSync(fd, 3 * 1024 * 1024 * 1024);
  fs.closeSync(fd);
  // Act
  const res = await explorer.read(root, 'huge.bin');
  // Assert
  assert.equal(res.kind, 'binary');
  assert.equal(res.size, 3 * 1024 * 1024 * 1024);
});

test('should_refuse_a_profile_whose_UUID_is_not_a_UUID', { skip: process.platform !== 'darwin' }, async () => {
  // Arrange: `security cms -D` decodes a profile signed by any certificate, so a crafted file is easy
  const { execFileSync } = require('node:child_process');
  const profiles = require('../src/profiles');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ipaswissknife-prof-'));
  const dest = path.join(dir, 'store', 'profiles');
  fs.writeFileSync(path.join(dir, 'p.plist'), plist.build({
    UUID: '../../escaped', Name: 'Crafted', ExpirationDate: new Date(Date.now() + 86400000),
    Entitlements: { 'application-identifier': 'ABCDE12345.com.example.app' },
  }));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', path.join(dir, 'k.pem'), '-out', path.join(dir, 'c.pem'), '-subj', '/CN=test', '-days', '1'], { stdio: 'ignore' });
  const crafted = path.join(dir, 'crafted.mobileprovision');
  execFileSync('openssl', ['cms', '-sign', '-nodetach', '-binary', '-in', path.join(dir, 'p.plist'), '-signer', path.join(dir, 'c.pem'), '-inkey', path.join(dir, 'k.pem'), '-outform', 'DER', '-out', crafted]);
  // Act + Assert
  await assert.rejects(profiles.importProfile(crafted, { dest }), (e) => e.code === 'PROFILE_INVALID');
  assert.equal(fs.existsSync(path.join(dir, 'escaped.mobileprovision')), false, 'nothing written outside the profile folder');
});

test('should_stop_a_tool_whose_output_passes_the_cap', async () => {
  // Arrange
  const { run } = require('../src/exec');
  // Act: 1 MB of output against a 10 KB cap
  const res = await run('dd', ['if=/dev/zero', 'bs=1000', 'count=1000'], { maxStdoutBytes: 10000, timeoutMs: 10000 });
  // Assert
  assert.equal(res.truncated, true);
  assert.ok(res.stdoutBuffer.length <= 10000, `kept ${res.stdoutBuffer.length} bytes`);
});

test('should_shorten_large_SQLite_cells_instead_of_loading_them', { skip: process.platform !== 'darwin' }, async () => {
  // Arrange: one 5 MB text cell and one 5 MB blob
  const { execFileSync } = require('node:child_process');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ipaswissknife-bigdb-'));
  execFileSync('sqlite3', [path.join(root, 'big.db'), "CREATE TABLE t(note TEXT, data BLOB); INSERT INTO t VALUES (printf('%.*c', 5242880, 'a'), zeroblob(5242880));"]);
  // Act
  const res = await explorer.read(root, 'big.db');
  // Assert
  const row = res.tables[0].rows[0];
  assert.ok(row.note.length <= 1001, `text cell kept ${row.note.length} characters`);
  assert.ok(row.note.endsWith('…'));
  assert.equal(row.data, '<blob 5242880 bytes>');
});
