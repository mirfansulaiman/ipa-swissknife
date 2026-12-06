'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const analyze = require('../src/analyze');
const { tmpDir, hasClang, zipDir } = require('./helpers');

const skip = hasClang ? false : 'needs macOS with clang';

// ---------- Pure functions: no fixture needed ----------

test('analyze: shannonEntropy is low for a repeated character, high for random-looking text', () => {
  assert.ok(analyze.shannonEntropy('aaaaaaaaaa') < 0.1);
  assert.ok(analyze.shannonEntropy('Xk9#mQ2$vL7pR4w') > 3);
});

test('analyze: byteEntropy is low for all-zero bytes, near max for uniformly distributed bytes', () => {
  assert.equal(analyze.byteEntropy(Buffer.alloc(1024, 0)), 0);
  const uniform = Buffer.alloc(256);
  for (let i = 0; i < 256; i += 1) uniform[i] = i;
  assert.ok(analyze.byteEntropy(uniform) > 7.9);
});

test('analyze: detectTrackers matches by bundled framework name and by binary string marker', () => {
  const dir = tmpDir('ipaswissknife-analyze-');
  fs.mkdirSync(path.join(dir, 'Frameworks'));
  fs.mkdirSync(path.join(dir, 'Frameworks', 'FirebaseAnalytics.framework'));
  const byFramework = analyze.detectTrackers(dir, '');
  assert.ok(byFramework.some((f) => f.title.includes('Firebase Analytics')));

  const emptyDir = tmpDir('ipaswissknife-analyze-');
  const byMarker = analyze.detectTrackers(emptyDir, 'noise\nAppsFlyer\nmore noise\n');
  assert.ok(byMarker.some((f) => f.title.includes('AppsFlyer')));
  assert.ok(!byMarker.some((f) => f.title.includes('Firebase')));
});

test('analyze: scanSecrets finds known patterns and redacts the evidence', () => {
  const stringsOutput = [
    'AKIAABCDEFGHIJKLMNOP',
    '-----BEGIN RSA PRIVATE KEY-----',
    'nothing interesting here',
  ].join('\n');
  const findings = analyze.scanSecrets(stringsOutput);
  const awsFinding = findings.find((f) => f.title.includes('AWS Access Key'));
  assert.ok(awsFinding);
  assert.equal(awsFinding.severity, 'high');
  assert.ok(!awsFinding.evidence.includes('AKIAABCDEFGHIJKLMNOP'), 'full key must not appear verbatim');
  assert.ok(findings.some((f) => f.title.includes('Private Key')));
});

test('analyze: scanSecrets flags a high-entropy token not matched by a named pattern', () => {
  const findings = analyze.scanSecrets('Xk9mQ2vL7pR4wZaB3cDeFgHiJkLmNoPqRs\nplain english words here\n');
  assert.ok(findings.some((f) => f.title === 'Possible high-entropy secret'));
});

test('analyze: scanSecrets does not flag a UUID as a high-entropy secret', () => {
  const findings = analyze.scanSecrets('123e4567-e89b-12d3-a456-426614174000\n');
  assert.ok(!findings.some((f) => f.title === 'Possible high-entropy secret'));
});

test('analyze: scanSecrets ignores a placeholder/example API key', () => {
  const findings = analyze.scanSecrets('AIzaSyXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\n');
  assert.ok(!findings.some((f) => f.title.includes('Google API Key')));
});

test('analyze: scanSecrets ignores a Swift-mangled symbol as a high-entropy secret', () => {
  const findings = analyze.scanSecrets('$s11FixtureApp0A0VMa_FQ0J2dT9pL4wXk8mZ\n');
  assert.ok(!findings.some((f) => f.title === 'Possible high-entropy secret'));
});

test('analyze: scanSecrets requires a JWT-shaped string to decode to a real JWT header', () => {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ sub: 'user123' })).toString('base64url');
  const realJwt = `${header}.${payload}.c2lnbmF0dXJlYnl0ZXNoZXJl`;
  const fakeJwt = 'eyJub3RfYV9qd3RfaGVhZGVyXzEyMzQ1.eyJub3RfYV9qd3RfcGF5bG9hZF8xMjM0NQ.c2lnbmF0dXJlYnl0ZXNoZXJl';
  assert.ok(analyze.scanSecrets(`${realJwt}\n`).some((f) => f.title.includes('JWT')));
  assert.ok(!analyze.scanSecrets(`${fakeJwt}\n`).some((f) => f.title.includes('JWT')));
});

test('analyze: looksLikePlaceholder flags repeated-character runs and example tokens', () => {
  assert.ok(analyze.looksLikePlaceholder('sk_live_XXXXXXXXXXXXXXXXXXXX'));
  assert.ok(analyze.looksLikePlaceholder('your_api_key_here'));
  assert.ok(!analyze.looksLikePlaceholder('Xk9mQ2vL7pR4wZaB3cDeFgH'));
});

test('analyze: scanSecrets does not flag CamelCase class/protocol names as high-entropy secrets', () => {
  const findings = analyze.scanSecrets('PushNotificationHandlerImpl\nTAMBlockingServiceImpl\nJWTConfigProvider\n');
  assert.ok(!findings.some((f) => f.title === 'Possible high-entropy secret'));
});

test('analyze: scanSecrets shows the full token for a high-entropy finding, not redacted', () => {
  const token = 'Xk9mQ2vL7pR4wZaB3cDeFgHiJkLmNoPqRs';
  const findings = analyze.scanSecrets(`${token}\n`);
  const f = findings.find((x) => x.title === 'Possible high-entropy secret');
  assert.equal(f.evidence, token);
});

test('analyze: analyzeNetwork flags NSAllowsArbitraryLoads and insecure exception domains', () => {
  const info = {
    NSAppTransportSecurity: {
      NSAllowsArbitraryLoads: true,
      NSExceptionDomains: {
        'legacy.example.com': { NSExceptionAllowsInsecureHTTPLoads: true, NSExceptionMinimumTLSVersion: 'TLSv1.0' },
      },
    },
  };
  const findings = analyze.analyzeNetwork(info, '');
  assert.ok(findings.some((f) => f.title === 'ATS disabled globally' && f.severity === 'high'));
  assert.ok(findings.some((f) => f.title.includes('Insecure HTTP allowed for legacy.example.com')));
  assert.ok(findings.some((f) => f.title.includes('Weak minimum TLS version for legacy.example.com')));
});

test('analyze: analyzeNetwork reports the secure default when no ATS key is present', () => {
  const findings = analyze.analyzeNetwork({}, '');
  assert.ok(findings.some((f) => f.title.includes('no exceptions declared') && f.severity === 'info' && f.source === 'Info.plist'));
});

test('analyze: analyzeNetwork finds a plain-HTTP endpoint in strings output but ignores localhost', () => {
  const findings = analyze.analyzeNetwork({}, 'reach http://api.example.com/v1 and http://localhost:8080/debug\n', 'MyApp');
  assert.ok(findings.some((f) => f.evidence === 'http://api.example.com/v1' && f.source === 'MyApp'));
  assert.ok(!findings.some((f) => f.evidence.includes('localhost')));
});

test('analyze: ATS findings carry Info.plist as their source, string-scan findings carry the binary name', () => {
  const info = { NSAppTransportSecurity: { NSAllowsArbitraryLoads: true } };
  const net = analyze.analyzeNetwork(info, 'http://insecure.example.com/api\n', 'Fixture');
  assert.ok(net.some((f) => f.title === 'ATS disabled globally' && f.source === 'Info.plist'));
  assert.ok(net.some((f) => f.evidence === 'http://insecure.example.com/api' && f.source === 'Fixture'));

  const secrets = analyze.scanSecrets('AKIAABCDEFGHIJKLMNOP\n', 'Fixture');
  assert.ok(secrets.some((f) => f.source === 'Fixture'));

  const trackers = analyze.detectTrackers('/nonexistent', 'AppsFlyer\n', 'Fixture');
  assert.ok(trackers.some((f) => f.source === 'Fixture'));
});

test('analyze: analyzeNetwork ignores plist/XML namespace URLs and printf-style URL templates', () => {
  const stringsOutput = [
    'http://www.apple.com/DTDs/PropertyList-1.0.dtd',
    'http://www.w3.org/2005/Atom',
    'http://%@.example.com/%@/profile',
    'http://real.example.com/api',
  ].join('\n');
  const findings = analyze.analyzeNetwork({}, stringsOutput);
  const evidence = findings.map((f) => f.evidence);
  assert.ok(!evidence.includes('http://www.apple.com/DTDs/PropertyList-1.0.dtd'));
  assert.ok(!evidence.includes('http://www.w3.org/2005/Atom'));
  assert.ok(!evidence.some((e) => e.includes('%@')));
  assert.ok(evidence.includes('http://real.example.com/api'));
});

test('analyze: analyzePermissions flags an empty usage description and a missing ATT prompt', () => {
  const info = { NSCameraUsageDescription: '', NSMicrophoneUsageDescription: 'Record voice memos' };
  const trackerFindings = [{ title: 'Firebase Analytics detected' }];
  const findings = analyze.analyzePermissions(info, trackerFindings);
  assert.ok(findings.some((f) => f.title.includes('Camera: empty usage description') && f.severity === 'high'));
  assert.ok(findings.some((f) => f.title === 'Microphone declared' && f.severity === 'info'));
  assert.ok(findings.some((f) => f.title.includes('without an ATT consent prompt')));
});

test('analyze: analyzePermissions does not flag a missing ATT prompt when no trackers are detected', () => {
  const findings = analyze.analyzePermissions({ NSCameraUsageDescription: 'See your face' }, []);
  assert.ok(!findings.some((f) => f.title.includes('ATT consent prompt')));
});

// ---------- Integration: a real extracted .ipa end to end ----------

function buildAnalyzeFixtureIpa() {
  const root = tmpDir('ipaswissknife-analyze-src-');
  const app = path.join(root, 'Payload', 'Fixture.app');
  fs.mkdirSync(path.join(app, 'Frameworks'), { recursive: true });
  const src = path.join(root, 'main.c');
  // Static strings, printed so clang/ld keep them in __cstring instead of
  // dead-stripping unreferenced data.
  fs.writeFileSync(src, `
#include <stdio.h>
int main(void) {
  const char *s1 = "AKIAABCDEFGHIJKLMNOP";
  const char *s2 = "http://insecure.example.com/api";
  const char *s3 = "AppsFlyer";
  printf("%s %s %s\\n", s1, s2, s3);
  return 0;
}
`);
  execFileSync('clang', ['-o', path.join(app, 'Fixture'), src]);
  fs.writeFileSync(path.join(app, 'Info.plist'), `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.fixture</string>
<key>CFBundleExecutable</key><string>Fixture</string>
<key>CFBundleName</key><string>Fixture</string>
<key>CFBundleShortVersionString</key><string>1.2.3</string>
<key>CFBundleVersion</key><string>45</string>
<key>MinimumOSVersion</key><string>15.0</string>
<key>NSCameraUsageDescription</key><string></string>
<key>NSAppTransportSecurity</key><dict>
  <key>NSAllowsArbitraryLoads</key><true/>
</dict>
</dict></plist>
`);
  const ipaFile = path.join(root, 'fixture.ipa');
  zipDir(root, ipaFile);
  return ipaFile;
}

test('analyze: analyzeBinaryEntropy reads real __TEXT sections from a compiled binary without throwing', { skip }, () => {
  const dir = tmpDir('ipaswissknife-analyze-macho-');
  const src = path.join(dir, 'main.c');
  fs.writeFileSync(src, 'int main(void){return 0;}\n');
  const bin = path.join(dir, 'fixture_bin');
  execFileSync('clang', ['-o', bin, src]);
  const macho = require('../src/macho');
  const slices = macho.readFileSlices(bin);
  assert.ok(slices.length > 0);
  const sections = macho.readSlice(bin, slices[0]);
  assert.ok(sections.some((s) => s.sectname.trim() === '__text' && s.size > 0));
  const findings = analyze.analyzeBinaryEntropy(bin);
  assert.ok(Array.isArray(findings));
});

test('analyze: run() produces findings across every category from a real extracted .ipa', { skip }, async () => {
  const ipaFile = buildAnalyzeFixtureIpa();
  const progress = [];
  const res = await analyze.run(ipaFile, { onProgress: (p) => progress.push(p.step) });

  assert.equal(res.bundleId, 'com.example.fixture');
  assert.ok(res.summary.total > 0);
  assert.ok(progress.includes('Trackers') && progress.includes('Secrets') && progress.includes('Network / ATS') && progress.includes('Permissions') && progress.includes('Binary entropy'));

  const byCategory = (cat) => res.findings.filter((f) => f.category === cat);
  assert.ok(byCategory('trackers').some((f) => f.title.includes('AppsFlyer')));
  assert.ok(byCategory('secrets').some((f) => f.title.includes('AWS Access Key')));
  assert.ok(byCategory('network').some((f) => f.title === 'ATS disabled globally'));
  assert.ok(byCategory('network').some((f) => f.evidence === 'http://insecure.example.com/api'));
  assert.ok(byCategory('permissions').some((f) => f.title.includes('Camera: empty usage description')));
  assert.equal(res.summary.byCategory.trackers, byCategory('trackers').length);
  assert.ok(byCategory('secrets').some((f) => f.source === 'Fixture'));
  assert.ok(byCategory('permissions').every((f) => f.source === 'Info.plist'));
});

test('analyze: run() cleans up its work folder even on success', { skip }, async () => {
  const ipaFile = buildAnalyzeFixtureIpa();
  const before = fs.readdirSync(require('node:os').tmpdir()).filter((n) => n.startsWith('ipa-analyze-'));
  await analyze.run(ipaFile);
  const after = fs.readdirSync(require('node:os').tmpdir()).filter((n) => n.startsWith('ipa-analyze-'));
  assert.equal(after.length, before.length);
});
