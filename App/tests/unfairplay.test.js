'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  decryptIpa, verifyIpa, setupCommand, doctor, openAppStore, listInstalledIOSApps, runSetupElevated, listModels,
  setUnfairplayPath, getUnfairplayPath, resolveBin, decryptFailure, pickModel, encryptedBinaries,
} = require('../src/unfairplay');
const { tmpDir, hasClang, buildFixtureApp, zipDir } = require('./helpers');

function writeInfoPlist(file, dict) {
  const body = Object.entries(dict).map(([k, v]) => `<key>${k}</key><string>${v}</string>`).join('');
  fs.writeFileSync(file, `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict>${body}</dict></plist>`);
}

// Every test below expects the bare 'unfairplay' command name. Pin that here,
// so a developer machine with a real ~/.local/bin/unfairplay (the documented
// default install location) does not silently swap in an absolute path and
// make these tests machine-dependent.
setUnfairplayPath('unfairplay');

test('unfairplay: setupCommand never runs sudo itself, only prints it', () => {
  assert.equal(setupCommand({ appPath: '/Applications/X.app' }), 'sudo unfairplay setup --app /Applications/X.app');
  assert.equal(
    setupCommand({ appPath: '/Applications/X.app', ipaPath: '/tmp/x.ipa' }),
    'sudo unfairplay setup --app /Applications/X.app --ipa /tmp/x.ipa',
  );
});

test('unfairplay: setupCommand quotes paths the shell would otherwise split or expand', () => {
  assert.equal(
    setupCommand({ appPath: "/Applications/My App $(id) it's.app", ipaPath: '/tmp/a;b.ipa' }),
    "sudo unfairplay setup --app '/Applications/My App $(id) it'\\''s.app' --ipa '/tmp/a;b.ipa'",
  );
  assert.equal(setupCommand({}), "sudo unfairplay setup --app '/Applications/<App>.app'", 'the placeholder is not a redirect');
});

// Field names match pkg/fairplay/decrypt.go's DecryptResult exactly: no JSON
// tags, so Go's capitalised names are the real stdout keys.
const REAL_DECRYPT_RESULT = {
  OutputPath: '/ignored/tool-side-path.ipa', OutputSHA256: 'abc123', ReportPath: '/ignored/report.json',
  EncryptedImages: 2, DecryptedPages: 4096, PlaintextVerified: true,
  LogicalKeySHA256: '', LogicalKeySHA256BySINF: { 'Payload/App.app/App': 'def456' },
  AccountDataStripped: true, RemovedLicenseFiles: 3, RemovedMetadataFields: 2,
};

test('unfairplay: decrypt writes the output file, parses the tool\'s JSON, and passes --report/--force/--strip-account-data', async () => {
  const dir = tmpDir('ipaswissknife-unfairplay-');
  const calls = [];
  const deps = {
    run: async (cmd, args) => {
      calls.push([cmd, ...args]);
      if (args[0] === '--version') return { code: 0, stdout: 'v1\n', stderr: '' };
      if (args[0] === 'decrypt') {
        const outIdx = args.indexOf('--output');
        fs.writeFileSync(args[outIdx + 1], 'plaintext-ipa');
        return { code: 0, stdout: JSON.stringify(REAL_DECRYPT_RESULT), stderr: '' };
      }
      return { code: 1, stdout: '', stderr: 'unexpected' };
    },
  };
  const res = await decryptIpa({ ipaPath: '/in/App.ipa', outputDir: dir }, deps);
  assert.equal(res.engine, 'unfairplay');
  assert.equal(path.basename(res.outputPath), 'App-decrypted.ipa');
  assert.equal(path.basename(res.reportPath), 'App-decrypted.report.json');
  assert.equal(fs.readFileSync(res.outputPath, 'utf8'), 'plaintext-ipa');
  assert.ok(!fs.existsSync(`${res.outputPath}.partial`), 'the .partial file is renamed away, not left behind');
  assert.deepEqual(calls.map((c) => c[0]), ['unfairplay', 'unfairplay']);

  const decryptArgs = calls[1];
  assert.ok(decryptArgs.includes('--report') && decryptArgs[decryptArgs.indexOf('--report') + 1] === res.reportPath, 'report path is ours, not the tool default next to the input');
  assert.ok(decryptArgs.includes('--force'));
  assert.ok(decryptArgs.includes('--strip-account-data'), 'on by default: this app never keeps the original account data longer than needed');

  assert.equal(res.outputSHA256, 'abc123');
  assert.equal(res.encryptedImages, 2);
  assert.equal(res.decryptedPages, 4096);
  assert.equal(res.plaintextVerified, true);
  assert.equal(res.accountDataStripped, true);
  assert.equal(res.removedLicenseFiles, 3);
});

test('unfairplay: a parse miss on stdout still returns the confirmed file, just without the extra detail', async () => {
  const dir = tmpDir('ipaswissknife-unfairplay-');
  const deps = {
    run: async (cmd, args) => {
      if (args[0] === '--version') return { code: 0, stdout: 'v1\n', stderr: '' };
      if (args[0] === 'decrypt') {
        fs.writeFileSync(args[args.indexOf('--output') + 1], 'plaintext-ipa');
        return { code: 0, stdout: 'not json', stderr: '' };
      }
      return { code: 1, stdout: '', stderr: '' };
    },
  };
  const res = await decryptIpa({ ipaPath: '/in/App.ipa', outputDir: dir }, deps);
  assert.ok(fs.existsSync(res.outputPath));
  assert.equal(res.encryptedImages, undefined);
});

test('unfairplay: stripAccountData can be turned off', async () => {
  const dir = tmpDir('ipaswissknife-unfairplay-');
  const calls = [];
  const deps = {
    run: async (cmd, args) => {
      calls.push(args);
      if (args[0] === '--version') return { code: 0, stdout: 'v1', stderr: '' };
      if (args[0] === 'decrypt') fs.writeFileSync(args[args.indexOf('--output') + 1], 'x');
      return { code: 0, stdout: '{}', stderr: '' };
    },
  };
  await decryptIpa({ ipaPath: '/in/App.ipa', outputDir: dir, stripAccountData: false }, deps);
  assert.ok(!calls[1].includes('--strip-account-data'));
});

test('unfairplay: a tool failure is reported with the raw output, and no partial file is left', async () => {
  const dir = tmpDir('ipaswissknife-unfairplay-');
  const deps = {
    run: async (cmd, args) => {
      if (args[0] === '--version') return { code: 0, stdout: 'v1\n', stderr: '' };
      return { code: 1, stdout: 'out line', stderr: 'model does not cover this account' };
    },
  };
  await assert.rejects(
    decryptIpa({ ipaPath: '/in/App.ipa', outputDir: dir }, deps),
    (e) => e.code === 'UNFAIRPLAY_DECRYPT_FAILED' && /model does not cover this account/.test(e.detail),
  );
  assert.equal(fs.readdirSync(dir).length, 0, 'no partial or empty file left behind');
});

test('unfairplay: missing binary is reported before any file work', async () => {
  const dir = tmpDir('ipaswissknife-unfairplay-');
  const calls = [];
  const deps = { run: async (cmd, args) => { calls.push(args[0]); return { code: 127, stdout: '', stderr: 'command not found' }; } };
  await assert.rejects(decryptIpa({ ipaPath: '/in/App.ipa', outputDir: dir }, deps), (e) => e.code === 'UNFAIRPLAY_MISSING');
  assert.deepEqual(calls, ['--version']);
});

test('unfairplay: doctor reads readiness from decrypt_ready, not the exit code', async () => {
  // Matches a real `unfairplay doctor` run: exit 0 even with nothing enrolled.
  const notReady = { run: async () => ({ code: 0, stdout: JSON.stringify({ schema: 'unfairplay-doctor-v1', ready: false, decrypt_ready: false }), stderr: '' }) };
  assert.equal((await doctor(notReady)).ready, false);
  const ready = { run: async () => ({ code: 0, stdout: JSON.stringify({ decrypt_ready: true }), stderr: '' }) };
  assert.equal((await doctor(ready)).ready, true);
});

test('unfairplay: doctor treats non-JSON stdout as not ready, never throws', async () => {
  const brokenOutput = { run: async () => ({ code: 1, stdout: '', stderr: 'error: diagnostic checks failed' }) };
  const res = await doctor(brokenOutput);
  assert.equal(res.ready, false);
  assert.equal(res.raw, null);
});

test('unfairplay: listInstalledIOSApps only finds apps with a Wrapper/*.app inside', async () => {
  const root = tmpDir('ipaswissknife-apps-');
  // A real "iPhone & iPad App on Mac": outer shell + Wrapper/<inner>.app.
  const inner = path.join(root, 'Coffee.app', 'Wrapper', 'CoffeeInner.app');
  fs.mkdirSync(inner, { recursive: true });
  writeInfoPlist(path.join(inner, 'Info.plist'), { CFBundleDisplayName: 'Coffee', CFBundleIdentifier: 'com.example.coffee' });
  // A native/Catalyst Mac app: no Wrapper/ at all - must be excluded.
  fs.mkdirSync(path.join(root, 'OneNote.app', 'Contents'), { recursive: true });
  // A non-.app directory and a stray file: must be ignored, not crash.
  fs.mkdirSync(path.join(root, 'not-an-app'));
  fs.writeFileSync(path.join(root, 'stray.txt'), 'x');

  const apps = await listInstalledIOSApps({ root });
  assert.deepEqual(apps, [{ appPath: path.join(root, 'Coffee.app'), name: 'Coffee', bundleId: 'com.example.coffee' }]);
});

test('unfairplay: listInstalledIOSApps falls back to the folder name if Info.plist is unreadable', async () => {
  const root = tmpDir('ipaswissknife-apps-');
  fs.mkdirSync(path.join(root, 'Odd.app', 'Wrapper', 'OddInner.app'), { recursive: true });
  const apps = await listInstalledIOSApps({ root });
  assert.deepEqual(apps, [{ appPath: path.join(root, 'Odd.app'), name: 'Odd', bundleId: '' }]);
});

test('unfairplay: listInstalledIOSApps on a missing directory returns empty, not a throw', async () => {
  assert.deepEqual(await listInstalledIOSApps({ root: '/no/such/dir' }), []);
});

test('unfairplay: listModels parses the selector and sha256 straight from the filename', async () => {
  const dir = tmpDir('ipaswissknife-models-');
  const sha = 'a'.repeat(64);
  fs.writeFileSync(path.join(dir, `c3730bcb-00000002-${sha}.bin`), Buffer.alloc(10));
  fs.writeFileSync(path.join(dir, 'not-a-model.txt'), 'x');
  const models = await listModels({ modelsDir: dir });
  assert.equal(models.length, 1);
  assert.equal(models[0].selector, 'c3730bcb-00000002');
  assert.equal(models[0].sha256, sha);
  assert.equal(models[0].size, 10);
});

test('unfairplay: listModels on a missing directory returns empty, not a throw', async () => {
  assert.deepEqual(await listModels({ modelsDir: '/no/such/dir' }), []);
});

test('unfairplay: openAppStore just opens the app, and surfaces a failure to open it', async () => {
  const ok = await openAppStore({ run: async (cmd, args) => { assert.deepEqual([cmd, args], ['open', ['-a', 'App Store']]); return { code: 0, stdout: '', stderr: '' }; } });
  assert.deepEqual(ok, { opened: true });
  await assert.rejects(
    openAppStore({ run: async () => ({ code: 1, stdout: '', stderr: 'nope' }) }),
    (e) => e.code === 'APP_STORE_OPEN_FAILED',
  );
});

test('unfairplay: runSetupElevated quotes paths for both the shell and the AppleScript literal', async () => {
  let seen;
  const deps = {
    run: async (cmd, args) => {
      if (args[0] === '--version') return { code: 0, stdout: 'v1', stderr: '' };
      seen = { cmd, args };
      return { code: 0, stdout: JSON.stringify({ schema: 'unfairplay-setup-v1', model: '/m.bin', model_sha256: 'abc', selector: 's', plaintext_verified: true, model_reused: false, success: true }), stderr: '' };
    },
  };
  const res = await runSetupElevated({ appPath: "/Applications/It's Coffee.app", ipaPath: '/tmp/a "b".ipa' }, deps);
  assert.equal(seen.cmd, 'osascript');
  assert.equal(seen.args[0], '-e');
  const script = seen.args[1];
  assert.match(script, /with administrator privileges/);
  // The AppleScript string literal must be valid: no bare unescaped quote breaks it.
  assert.doesNotMatch(script.replace(/\\"/g, ''), /"[^"]*"[^"]*"with administrator/);
  // sh single-quote escaping of It's Coffee.app: close quote, escaped ', reopen quote.
  assert.match(script, /It'\\\\''s Coffee\.app/);
  assert.equal(res.model, '/m.bin');
  assert.equal(res.modelSha256, 'abc');
  assert.equal(res.plaintextVerified, true);
});

test('unfairplay: runSetupElevated maps a declined password prompt to cancelled, not a generic failure', async () => {
  const deps = {
    run: async (cmd, args) => (args[0] === '--version'
      ? { code: 0, stdout: 'v1', stderr: '' }
      : { code: 1, stdout: '', stderr: 'execution error: User canceled. (-128)' }),
  };
  await assert.rejects(runSetupElevated({ appPath: '/Applications/X.app' }, deps), (e) => e.cancelled === true);
});

test('unfairplay: runSetupElevated reports a real failure with the raw output', async () => {
  const deps = {
    run: async (cmd, args) => (args[0] === '--version'
      ? { code: 0, stdout: 'v1', stderr: '' }
      : { code: 1, stdout: '', stderr: 'error: installed app path must name an .app directory' }),
  };
  await assert.rejects(
    runSetupElevated({ appPath: '/Applications/X.app' }, deps),
    (e) => e.code === 'UNFAIRPLAY_SETUP_FAILED' && /must name an .app directory/.test(e.detail),
  );
});

test('unfairplay: decrypt passes --model when a model path is chosen', async () => {
  const dir = tmpDir('ipaswissknife-unfairplay-');
  const calls = [];
  const deps = {
    run: async (cmd, args) => {
      calls.push(args);
      if (args[0] === '--version') return { code: 0, stdout: 'v1', stderr: '' };
      if (args[0] === 'decrypt') fs.writeFileSync(args[args.indexOf('--output') + 1], 'x');
      return { code: 0, stdout: '{}', stderr: '' };
    },
  };
  const model = path.join(dir, 'm.bin');
  fs.writeFileSync(model, 'model');
  await decryptIpa({ ipaPath: '/in/App.ipa', outputDir: dir, modelPath: model }, deps);
  const decryptArgs = calls[1];
  assert.equal(decryptArgs[decryptArgs.indexOf('--model') + 1], model);
});

const versionOk = (args) => args[0] === '--version' && { code: 0, stdout: 'v1', stderr: '' };

test('unfairplay: decrypt stops early, without running the tool, when the archive is already decrypted', async () => {
  const dir = tmpDir('ipaswissknife-unfairplay-');
  const calls = [];
  const deps = {
    run: async (cmd, args) => { calls.push(args[0]); return versionOk(args) || { code: 0, stdout: '{}', stderr: '' }; },
    encryptedBinaries: async () => [],
  };
  const res = await decryptIpa({ ipaPath: '/in/App.ipa', outputDir: dir }, deps);
  assert.equal(res.alreadyDecrypted, true);
  assert.equal(res.outputPath, '/in/App.ipa');
  assert.ok(!calls.includes('decrypt'));
});

test('unfairplay: decrypt still runs the tool when the encryption pre-check itself fails', async () => {
  const dir = tmpDir('ipaswissknife-unfairplay-');
  const calls = [];
  const deps = {
    run: async (cmd, args) => {
      calls.push(args[0]);
      if (args[0] === 'decrypt') fs.writeFileSync(args[args.indexOf('--output') + 1], 'x');
      return versionOk(args) || { code: 0, stdout: '{}', stderr: '' };
    },
    encryptedBinaries: async () => { throw new Error('unzip failed'); },
  };
  const res = await decryptIpa({ ipaPath: '/in/App.ipa', outputDir: dir }, deps);
  assert.ok(calls.includes('decrypt'));
  assert.ok(!res.alreadyDecrypted);
});

test('unfairplay: decrypt re-checks its own output and reports binaries still encrypted as missing', async () => {
  const dir = tmpDir('ipaswissknife-unfairplay-');
  const checked = [];
  const deps = {
    run: async (cmd, args) => {
      if (args[0] === 'decrypt') fs.writeFileSync(args[args.indexOf('--output') + 1], 'x');
      return versionOk(args) || { code: 0, stdout: '{}', stderr: '' };
    },
    encryptedBinaries: async (p) => {
      checked.push(p);
      return p === '/in/App.ipa' ? ['App', 'PlugIns/Share.appex/Share'] : ['PlugIns/Share.appex/Share'];
    },
  };
  const res = await decryptIpa({ ipaPath: '/in/App.ipa', outputDir: dir }, deps);
  assert.deepEqual(checked, ['/in/App.ipa', res.outputPath]);
  assert.deepEqual(res.missing, ['PlugIns/Share.appex/Share']);
});

test('unfairplay: decrypt refuses a chosen model file that no longer exists, before running anything', async () => {
  const dir = tmpDir('ipaswissknife-unfairplay-');
  const calls = [];
  const deps = { run: async (cmd, args) => { calls.push(args[0]); return versionOk(args) || { code: 0, stdout: '', stderr: '' }; }, encryptedBinaries: async () => ['App'] };
  await assert.rejects(
    decryptIpa({ ipaPath: '/in/App.ipa', outputDir: dir, modelPath: path.join(dir, 'gone.bin') }, deps),
    (e) => e.code === 'UNFAIRPLAY_MODEL_MISSING',
  );
  assert.ok(!calls.includes('decrypt'));
});

// Each line is the tool's own error text (unfairplay source at d750308), as
// main.go prints it: "error: <wrapped chain>".
const REAL_FAILURES = {
  UNFAIRPLAY_NO_MODEL: [
    'error: no saved enrollment models; run unfairplay setup or pass --model',
    'error: inspect FairPlay enrollment model registry: FairPlay enrollment model registry contains no .bin models',
  ],
  UNFAIRPLAY_MODEL_PERMISSIONS: [
    'error: inspect FairPlay enrollment model: FairPlay enrollment model /x/a.bin must not be accessible by group or other users',
    'error: model directory must be mode 0700 or stricter',
  ],
  UNFAIRPLAY_MODEL_AMBIGUOUS: ['error: decrypt Payload/A.app/A: FairPlay model registry has multiple models that decode SINF for selector 0x1234'],
  UNFAIRPLAY_MODEL_MISMATCH: [
    'error: decrypt Payload/A.app/A: enrollment model cannot decode SINF 0x1234 (sinf_sha256=ab priv_bytes=96 priv_sha256=cd); recover a model from the account that acquired this IPA: SINF does not match the selected FairPlay model',
    'error: FairPlay model registry has no model that decodes SINF for selector 0x1234',
    'error: FairPlay model registry has no model for selector 0x1234',
    'error: enrollment model is bound to selector 0x1, but IPA has 0x2 (sinf_sha256=ab priv_bytes=96 priv_sha256=cd)',
    'error: no version-2 enrollment model matches SINF selector 0x1234',
  ],
  UNFAIRPLAY_PLAINTEXT_MISMATCH: ['error: validate Payload/A.app/A: Payload/A.app/A: plaintext page hash mismatch (3/120)'],
  UNFAIRPLAY_NO_SINF: ['error: IPA contains no SINF files', 'error: encrypted Mach-O "Payload/A.app/PlugIns/S.appex/S" has no declared or adjacent SINF'],
  UNFAIRPLAY_NOT_ENCRYPTED: ['error: IPA contains no supported encrypted Mach-O images'],
  UNFAIRPLAY_UNSUPPORTED_BINARY: ['error: Payload/A.app/A: Mach-O needs a generic arm64 slice (32-bit and arm64e-only apps are unsupported)'],
  UNFAIRPLAY_INVALID_IPA: ['error: input must be an IPA', 'error: IPA must contain exactly one top-level Payload app'],
};

test('unfairplay: decryptFailure maps every known tool error text to its own code and keeps the raw output', () => {
  for (const [code, lines] of Object.entries(REAL_FAILURES)) {
    for (const line of lines) {
      const e = decryptFailure(line);
      assert.equal(e.code, code, line);
      assert.equal(e.detail, line);
      assert.ok(e.hint, `${code} has a hint`);
    }
  }
  assert.equal(decryptFailure('panic: index out of range').code, 'UNFAIRPLAY_DECRYPT_FAILED');
});

test('unfairplay: the account-mismatch hint depends on whether a specific model was chosen', () => {
  const line = REAL_FAILURES.UNFAIRPLAY_MODEL_MISMATCH[0];
  assert.match(decryptFailure(line, { modelChosen: true }).hint, /Use the newest saved model/);
  assert.doesNotMatch(decryptFailure(line, { modelChosen: false }).hint, /Use the newest saved model/);
});

test('unfairplay: a tool "nothing encrypted" failure is returned as already decrypted, not an error', async () => {
  const dir = tmpDir('ipaswissknife-unfairplay-');
  const deps = {
    run: async (cmd, args) => versionOk(args) || { code: 1, stdout: '', stderr: 'error: IPA contains no supported encrypted Mach-O images' },
    encryptedBinaries: async () => { throw new Error('could not inspect'); },
  };
  const res = await decryptIpa({ ipaPath: '/in/App.ipa', outputDir: dir }, deps);
  assert.equal(res.alreadyDecrypted, true);
});

test('unfairplay: a failed decrypt surfaces the classified error with the raw output', async () => {
  const dir = tmpDir('ipaswissknife-unfairplay-');
  const deps = {
    run: async (cmd, args) => versionOk(args) || { code: 1, stdout: '', stderr: 'no saved enrollment models; run unfairplay setup or pass --model' },
    encryptedBinaries: async () => ['App'],
  };
  await assert.rejects(decryptIpa({ ipaPath: '/in/App.ipa', outputDir: dir }, deps), (e) => e.code === 'UNFAIRPLAY_NO_MODEL');
});

test('unfairplay: verify passes --model and throws the classified error on failure', async () => {
  let verifyArgs;
  const ok = { run: async (cmd, args) => { if (args[0] === 'verify') verifyArgs = args; return versionOk(args) || { code: 0, stdout: 'ok', stderr: '' }; } };
  await verifyIpa('/in/App.ipa', { modelPath: '/m.bin' }, ok);
  assert.equal(verifyArgs[verifyArgs.indexOf('--model') + 1], '/m.bin');
  const bad = { run: async (cmd, args) => versionOk(args) || { code: 1, stdout: '', stderr: 'error: FairPlay model registry has no model that decodes SINF for selector 0x1234' } };
  await assert.rejects(verifyIpa('/in/App.ipa', {}, bad), (e) => e.code === 'UNFAIRPLAY_MODEL_MISMATCH');
});

test('unfairplay: encryptedBinaries finds nothing encrypted in a plain compiled .ipa and cleans up after itself', { skip: hasClang ? false : 'needs macOS with clang' }, async () => {
  const root = tmpDir('ipaswissknife-unfairplay-src-');
  buildFixtureApp(root);
  const ipaFile = path.join(tmpDir('ipaswissknife-unfairplay-out-'), 'plain.ipa');
  zipDir(root, ipaFile);
  const before = fs.readdirSync(require('node:os').tmpdir()).filter((n) => n.startsWith('ipa-swissknife-unfairplay-check-')).length;
  assert.deepEqual(await encryptedBinaries(ipaFile), []);
  const after = fs.readdirSync(require('node:os').tmpdir()).filter((n) => n.startsWith('ipa-swissknife-unfairplay-check-')).length;
  assert.equal(after, before);
});

test('unfairplay: pickModel keeps the last-used model only while it still exists', () => {
  const models = [{ path: '/m/a.bin' }, { path: '/m/b.bin' }];
  assert.equal(pickModel(models, '/m/b.bin'), '/m/b.bin');
  assert.equal(pickModel(models, '/m/gone.bin'), '');
  assert.equal(pickModel(models, null), '');
});

test('unfairplay: verify runs a dry run and reports ok without writing a file', async () => {
  const deps = { run: async (cmd, args) => (args[0] === '--version' ? { code: 0, stdout: 'v1', stderr: '' } : { code: 0, stdout: 'plaintext_verified=true', stderr: '' }) };
  const res = await verifyIpa('/in/App.ipa', {}, deps);
  assert.equal(res.ok, true);
  assert.match(res.output, /plaintext_verified=true/);
});

test('unfairplay: resolveBin falls back to a bare name when nothing is configured and the default local path does not exist', () => {
  try {
    setUnfairplayPath(null);
    assert.equal(resolveBin(path.join(tmpDir('ipaswissknife-unfairplay-'), 'does-not-exist')), 'unfairplay');
  } finally {
    setUnfairplayPath('unfairplay');
  }
});

test('unfairplay: resolveBin auto-detects an executable at the default local path when nothing is configured', () => {
  const dir = tmpDir('ipaswissknife-unfairplay-');
  const candidate = path.join(dir, 'unfairplay');
  fs.writeFileSync(candidate, '#!/bin/sh\n', { mode: 0o755 });
  try {
    setUnfairplayPath(null);
    assert.equal(resolveBin(candidate), candidate);
  } finally {
    setUnfairplayPath('unfairplay');
  }
});

test('unfairplay: an explicit configured path always wins over auto-detection', () => {
  const dir = tmpDir('ipaswissknife-unfairplay-');
  const candidate = path.join(dir, 'unfairplay');
  fs.writeFileSync(candidate, '#!/bin/sh\n', { mode: 0o755 });
  try {
    setUnfairplayPath('/opt/custom/unfairplay');
    assert.equal(resolveBin(candidate), '/opt/custom/unfairplay');
    const info = getUnfairplayPath();
    assert.equal(info.configured, '/opt/custom/unfairplay');
    assert.equal(info.resolved, '/opt/custom/unfairplay');
  } finally {
    setUnfairplayPath('unfairplay');
  }
});

test('unfairplay: setUnfairplayPath("") clears the override back to auto-detection', () => {
  try {
    setUnfairplayPath('/opt/custom/unfairplay');
    setUnfairplayPath('');
    assert.equal(getUnfairplayPath().configured, null);
  } finally {
    setUnfairplayPath('unfairplay');
  }
});

test('unfairplay: the elevated setup command embeds the resolved absolute path, not a bare name relying on the elevated shell\'s own PATH', async () => {
  let seen;
  const deps = {
    run: async (cmd, args) => {
      if (args[0] === '--version') return { code: 0, stdout: 'v1', stderr: '' };
      seen = { cmd, args };
      return { code: 0, stdout: JSON.stringify({ model: '/m.bin', model_sha256: 'abc', selector: 's', plaintext_verified: true }), stderr: '' };
    },
  };
  try {
    setUnfairplayPath('/opt/custom/unfairplay');
    await runSetupElevated({ appPath: '/Applications/X.app' }, deps);
    assert.match(seen.args[1], /'\/opt\/custom\/unfairplay' setup/);
  } finally {
    setUnfairplayPath('unfairplay');
  }
});
