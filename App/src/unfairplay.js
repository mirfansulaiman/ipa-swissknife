'use strict';
// Alternate decrypt engine: github.com/DrWhax/unfairplay. Run as an external
// tool (spawned by name, exactly like codesign or xcodebuild), never vendored.
//
// Flags and doctor's JSON shape below are confirmed against a real build of
// the tool (go build ./cmd/unfairplay, version dev-d7503082a59e), not just its
// README. decrypt's and verify's failure texts (including a recovered model
// from the wrong account) are taken from the tool's own source at that commit;
// see FAILURE_RULES below.
//
// Why this exists alongside the Frida engine: unfairplay recovers a FairPlay
// model from THIS MAC's own native App Store enrollment (SC Info, root-owned,
// under /var or /Library), not from the in-app Acquire sign-in. The two
// sign-ins are unrelated protocols and cannot be merged:
//   - Acquire sign-in: application-level, talks Apple's private buy/download
//     API directly (this app's helper/).
//   - unfairplay enrollment: OS-level, written only by macOS's native
//     fairplayd/appstored when the Mac's own App Store app installs a title.
// Both must be the same Apple ID for a downloaded .ipa's licence to match the
// recovered model, but they are set up separately. `setup` needs sudo; it can
// be run elevated through macOS's own authentication dialog (runSetupElevated,
// below) or copy-pasted into Terminal (setupCommand) - either way the command
// shown is exact, and the password never passes through this app's own code.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { run, runOk, cancelled } = require('./exec');
const { AppError } = require('./errors');
const ipa = require('./ipa');

// Every still-encrypted Mach-O in the archive, relative to the .app. Reuses the
// Frida engine's own check so both engines agree on "already decrypted".
async function encryptedBinaries(ipaPath, { signal } = {}) {
  const { stillEncrypted } = require('./decrypt');
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'ipa-swissknife-unfairplay-check-'));
  try {
    const appPath = await ipa.extractIpa(ipaPath, path.join(work, 'x'), { signal });
    return stillEncrypted(appPath);
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

const defaults = { run, runOk, encryptedBinaries };
const MODELS_DIR = path.join(os.homedir(), 'Library', 'Application Support', 'unfairplay', 'models');

// A GUI-launched app's PATH (even after fixPath.js adopts the login shell's)
// may still not cover wherever the user put the binary - "go install" and
// manual builds land in different places per machine. Rather than guess, this
// app checks one conventional default (the directory the written setup
// instructions suggest) and otherwise lets the user pin an exact path; both
// are used everywhere, including inside the elevated AppleScript shell below,
// whose own PATH is independent of this process's and cannot be fixed by
// fixPath.js at all.
const DEFAULT_LOCAL_BIN = path.join(os.homedir(), '.local', 'bin', 'unfairplay');
let configuredBin = null;

function setUnfairplayPath(p) {
  configuredBin = p && String(p).trim() ? String(p).trim() : null;
}

function resolveBin(localCandidate = DEFAULT_LOCAL_BIN) {
  if (configuredBin) return configuredBin;
  try {
    fs.accessSync(localCandidate, fs.constants.X_OK);
    return localCandidate;
  } catch {
    return 'unfairplay';
  }
}

function getUnfairplayPath() {
  return { configured: configuredBin, resolved: resolveBin(), default: DEFAULT_LOCAL_BIN };
}

async function available(deps = defaults) {
  const res = await deps.run(resolveBin(), ['--version']);
  return res.code === 0 ? { ok: true, version: res.stdout.trim() || res.stderr.trim() } : { ok: false };
}

// `doctor`'s exit code is not the readiness signal: it is 0 even when nothing
// is enrolled yet, and 1 only for a hard error such as a bad --ipa path. The
// readiness signal is the "decrypt_ready" field of its JSON stdout.
async function doctor(deps = defaults) {
  const res = await deps.run(resolveBin(), ['doctor']);
  let parsed = null;
  try { parsed = JSON.parse(res.stdout); } catch { /* not JSON: an older/newer tool, or a hard error with no report */ }
  return { ready: Boolean(parsed && parsed.decrypt_ready), raw: parsed, output: `${res.stdout}\n${res.stderr}`.trim() };
}

// The exact command, shown for transparency even when run elevated below:
// the user always sees precisely what will run as root before it runs.
function setupCommand({ appPath, ipaPath } = {}) {
  // The user pastes this into Terminal as root, so app and file names must not
  // be split or expanded by the shell. Plain paths stay unquoted for reading.
  const arg = (v) => (/^[A-Za-z0-9_./-]+$/.test(v) ? v : shQuote(v));
  const parts = [arg(resolveBin()), 'setup', '--app', arg(appPath || '/Applications/<App>.app')];
  if (ipaPath) parts.push('--ipa', arg(ipaPath));
  return `sudo ${parts.join(' ')}`;
}

// Opens the real native App Store app. Its catalog, search and install flow
// cannot be embedded or scripted from here: App Store.app has no AppleScript
// dictionary and no public API for browsing or installing. This only gets
// the user to it; the rest (find an iPhone/iPad-only title, install, open it
// once) is manual, same as the written instructions.
async function openAppStore(deps = defaults) {
  const res = await deps.run('open', ['-a', 'App Store']);
  if (res.code !== 0) throw new AppError('APP_STORE_OPEN_FAILED', 'Could not open the App Store', 'Open it yourself from Launchpad or Spotlight.', res.stderr.trim());
  return { opened: true };
}

// Only a real "iPhone & iPad App on Mac" install has this layout: the outer
// .app is a thin wrapper around an inner iOS-format .app in Wrapper/. This is
// the exact check unfairplay's own normalizeInstalledApp() makes (confirmed
// from pkg/fairplay/enrollment_capture.go), so a listed app is guaranteed to
// be the right kind - no guessing from store metadata, which this app cannot
// read reliably anyway. A plain native/Catalyst Mac app (no Wrapper/) never
// appears here, which is exactly why Microsoft OneNote did not work earlier.
async function listInstalledIOSApps({ root = '/Applications' } = {}) {
  let entries;
  try {
    entries = fs.readdirSync(root, { withFileTypes: true });
  } catch {
    return [];
  }
  const out = [];
  for (const entry of entries) {
    if (!entry.isDirectory() || !entry.name.toLowerCase().endsWith('.app')) continue;
    const appPath = path.join(root, entry.name);
    const wrapper = path.join(appPath, 'Wrapper');
    let innerName;
    try {
      innerName = fs.readdirSync(wrapper).find((n) => n.toLowerCase().endsWith('.app'));
    } catch {
      continue; // no Wrapper/: a native or Catalyst Mac app, not this kind
    }
    if (!innerName) continue;
    let name = path.basename(entry.name, '.app');
    let bundleId = '';
    try {
      const info = await ipa.readInfoPlist(path.join(wrapper, innerName));
      name = info.CFBundleDisplayName || info.CFBundleName || name;
      bundleId = info.CFBundleIdentifier || '';
    } catch { /* keep the folder name; the app path below still works for setup */ }
    out.push({ appPath, name, bundleId });
  }
  return out.sort((a, b) => a.name.localeCompare(b.name));
}

function shQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}
function appleScriptQuote(value) {
  return String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

// Runs `setup` elevated via macOS's own authentication dialog (AppleScript
// "do shell script ... with administrator privileges"), the same consented-
// elevation pattern Homebrew's and Docker Desktop's installers use: the
// password goes to the OS dialog, never through this app's code, and the
// user sees the exact command (setupCommand(), above) before approving.
// No shell is otherwise used anywhere in this app; this is the one place a
// shell command string is built, and it is quoted for both layers: once for
// the /bin/sh "do shell script" runs, once for the AppleScript string literal
// osascript -e takes. On success, stdout is the setup JSON (confirmed shape:
// schema unfairplay-setup-v1, model, model_sha256, selector,
// plaintext_verified, decrypted_pages, encrypted_images, success, warning).
async function runSetupElevated({ appPath, ipaPath, signal } = {}, deps = defaults) {
  await requireAvailable(deps);
  const parts = [shQuote(resolveBin()), 'setup', '--app', shQuote(appPath)];
  if (ipaPath) parts.push('--ipa', shQuote(ipaPath));
  const shellCmd = parts.join(' ');
  const script = `do shell script "${appleScriptQuote(shellCmd)}" with administrator privileges with prompt "IPA Swissknife needs administrator access to run unfairplay setup."`;
  const res = await deps.run('osascript', ['-e', script], { signal });
  if (res.code !== 0) {
    if (/User canceled/i.test(res.stderr)) throw cancelled();
    throw new AppError(
      'UNFAIRPLAY_SETUP_FAILED',
      'unfairplay setup failed',
      'Read the raw output below. A common cause: the chosen app is not an "iPhone & iPad App on Mac" (no Wrapper/ inside it), or it was never opened once after installing.',
      `${res.stdout}\n${res.stderr}`.trim(),
    );
  }
  let parsed = null;
  try { parsed = JSON.parse(res.stdout); } catch { /* unexpected output shape; raw stays available */ }
  return {
    model: parsed && parsed.model,
    modelSha256: parsed && parsed.model_sha256,
    selector: parsed && parsed.selector,
    plaintextVerified: parsed && parsed.plaintext_verified,
    modelReused: parsed && parsed.model_reused,
    raw: parsed,
    output: res.stdout.trim(),
  };
}

// Lists saved models from unfairplay's own directory (no "list models"
// subcommand exists; this only reads the directory it already documents).
// The filename itself encodes the selector unfairplay already printed at
// setup time ("<selector-part>-<sha256>.bin"), so no binary parsing is
// needed to show which model is which.
async function listModels({ modelsDir = MODELS_DIR } = {}) {
  let names;
  try {
    names = fs.readdirSync(modelsDir);
  } catch {
    return [];
  }
  const out = [];
  for (const name of names) {
    if (!name.endsWith('.bin')) continue;
    const full = path.join(modelsDir, name);
    let stat;
    try { stat = fs.statSync(full); } catch { continue; }
    const m = /^(.+)-([0-9a-f]{64})\.bin$/i.exec(name);
    out.push({
      path: full,
      selector: m ? m[1] : name,
      sha256: m ? m[2] : '',
      size: stat.size,
      mtime: stat.mtimeMs,
    });
  }
  return out.sort((a, b) => b.mtime - a.mtime);
}

async function requireAvailable(deps = defaults) {
  const a = await available(deps);
  if (!a.ok) {
    throw new AppError(
      'UNFAIRPLAY_MISSING',
      'unfairplay is not installed',
      `Build it from github.com/DrWhax/unfairplay (go build -o unfairplay ./cmd/unfairplay) and put it at ${DEFAULT_LOCAL_BIN}, or set its exact path under "Unfairplay location" below. Currently looking at: ${resolveBin()}.`,
    );
  }
  return a;
}

// Decrypts ipaPath to outputDir/<name>-decrypted.ipa using the model already
// recovered by a prior `setup` run. A nonzero exit (confirmed: 1, with
// "no saved enrollment models; run unfairplay setup or pass --model" on
// stderr, when nothing is enrolled) raises UNFAIRPLAY_DECRYPT_FAILED with the
// raw output, so a different real failure is still visible in the log.
//
// On success, stdout is the DecryptResult struct as JSON (confirmed from
// pkg/fairplay/decrypt.go: OutputPath, OutputSHA256, ReportPath,
// EncryptedImages, DecryptedPages, PlaintextVerified, LogicalKeySHA256,
// LogicalKeySHA256BySINF, AccountDataStripped, RemovedLicenseFiles,
// RemovedMetadataFields - no JSON tags, so Go's capitalised field names are
// the real keys). --report is passed explicitly: left unset, it defaults to
// "<INPUT-stem>.decrypted.json", dropping a stray file next to the download
// instead of beside our own output. --force lets a retry replace a partial
// file a crashed previous run left behind.
async function decryptIpa(opts, deps = defaults) {
  const {
    ipaPath, outputDir, signal, stripAccountData = true, modelPath, onProgress = () => {},
    log = { info() {}, warn() {}, error() {}, tool() {} },
  } = opts;
  if (signal && signal.aborted) throw cancelled();
  await requireAvailable(deps);
  if (modelPath && !fs.existsSync(modelPath)) {
    throw new AppError('UNFAIRPLAY_MODEL_MISSING', 'The chosen model file is gone', 'Pick another model, or "Use the newest saved model".', modelPath);
  }

  // The tool would fail or no-op on a plaintext archive; checking first gives
  // a clear answer in seconds. Advisory only: if the archive cannot be
  // inspected here, unfairplay itself still gets the final say.
  onProgress({ step: 'Check encryption', status: 'running', percent: 5, message: 'Looking for FairPlay-encrypted binaries' });
  const check = deps.encryptedBinaries || encryptedBinaries;
  let encrypted = null;
  try {
    encrypted = await check(ipaPath, { signal });
  } catch (e) {
    if (e && e.cancelled) throw e;
    log.warn(`[unfairplay] could not pre-check encryption, continuing: ${e && e.message}`);
  }
  if (encrypted && encrypted.length === 0) {
    log.info('[unfairplay] archive has no encrypted binaries; nothing to decrypt');
    onProgress({ step: 'Check encryption', status: 'done', percent: 100, message: 'Already decrypted' });
    return { outputPath: ipaPath, engine: 'unfairplay', alreadyDecrypted: true };
  }
  if (encrypted) log.info(`[unfairplay] ${encrypted.length} encrypted binar${encrypted.length === 1 ? 'y' : 'ies'}: ${encrypted.join(', ')}`);

  fs.mkdirSync(outputDir, { recursive: true });
  const base = path.basename(ipaPath, '.ipa');
  const outputPath = path.join(outputDir, `${base}-decrypted.ipa`);
  const reportPath = path.join(outputDir, `${base}-decrypted.report.json`);
  const partial = `${outputPath}.partial`;
  onProgress({ step: 'Decrypt with unfairplay', status: 'running', percent: 10, message: 'Recovering plaintext from the enrolled model' });
  log.info(`[unfairplay] decrypt ${ipaPath}${modelPath ? ` with model ${path.basename(modelPath)}` : ''}`);
  const args = ['decrypt', '--input', ipaPath, '--output', partial, '--report', reportPath, '--force'];
  if (stripAccountData) args.push('--strip-account-data');
  if (modelPath) args.push('--model', modelPath);
  const res = await deps.run(resolveBin(), args, { signal, onLine: (l) => log.tool(l) });
  if (res.code !== 0 || !fs.existsSync(partial)) {
    fs.rmSync(partial, { force: true });
    const failure = decryptFailure(`${res.stdout}\n${res.stderr}`.trim(), { modelChosen: Boolean(modelPath) });
    // Same answer the pre-check gives, reached when that check could not run.
    if (failure.code === 'UNFAIRPLAY_NOT_ENCRYPTED') {
      log.info('[unfairplay] tool reports no encrypted images; nothing to decrypt');
      return { outputPath: ipaPath, engine: 'unfairplay', alreadyDecrypted: true };
    }
    throw failure;
  }
  fs.renameSync(partial, outputPath);
  // The tool's own JSON is the source of truth for what it did; a parse miss
  // (format change, nothing printed) still returns the file that was already
  // confirmed to exist above, just without the extra detail.
  let detail = {};
  try {
    const result = JSON.parse(res.stdout);
    detail = {
      outputSHA256: result.OutputSHA256,
      encryptedImages: result.EncryptedImages,
      decryptedPages: result.DecryptedPages,
      plaintextVerified: result.PlaintextVerified,
      accountDataStripped: result.AccountDataStripped,
      removedLicenseFiles: result.RemovedLicenseFiles,
      removedMetadataFields: result.RemovedMetadataFields,
    };
  } catch { /* file exists either way; stdout just was not the expected JSON */ }

  // Independent check of the result with the same cryptid test used before
  // the run: the tool's own success JSON does not list binaries it skipped.
  onProgress({ step: 'Check result', status: 'running', percent: 95, message: 'Checking the output for binaries still encrypted' });
  let missing = [];
  try {
    missing = await check(outputPath, { signal });
  } catch (e) {
    if (e && e.cancelled) throw e;
    log.warn(`[unfairplay] could not check the output, skipping: ${e && e.message}`);
  }
  if (missing.length) log.warn(`[unfairplay] still encrypted after decrypt: ${missing.join(', ')}`);
  onProgress({ step: 'Decrypt with unfairplay', status: 'done', percent: 100, message: 'Decrypted .ipa written' });
  log.info(`[unfairplay] wrote ${outputPath}${detail.encryptedImages != null ? ` (${detail.decryptedPages} page(s) across ${detail.encryptedImages} image(s), plaintext_verified=${detail.plaintextVerified})` : ''}`);
  return { outputPath, reportPath, engine: 'unfairplay', missing, ...detail };
}

// Splits a failed decrypt/verify into the case the user can act on. Every
// pattern below is copied from the tool's own error strings in its source
// (github.com/DrWhax/unfairplay at commit d750308, the same build as the
// confirmed dev-d7503082a59e binary; mostly pkg/fairplay/provider.go,
// current_sinf.go and macos_sinf.go). The CLI prints them as one
// "error: <wrapped chain>" line on stderr, so a later rule only sees what no
// earlier rule claimed. Anything unmatched still gets the generic code, and
// the raw output is always attached.
const MODEL_MISMATCH_RES = [
  /enrollment model cannot decode SINF/i, // the tool's own "recover a model from the account that acquired this IPA"
  /model registry has no model that decodes SINF/i,
  /model registry has no model for selector/i,
  /enrollment model is bound to selector .* but IPA has/i,
  /no version-2 enrollment model matches SINF selector/i,
  /enrollment model selector does not match SINF selector/i,
  /SINF does not match the selected FairPlay model/i,
  /credential does not decode the SINF private record/i,
];

const FAILURE_RULES = [
  {
    code: 'UNFAIRPLAY_NO_MODEL',
    test: [/no saved enrollment models/i, /(model directory|model registry) contains no \.bin models/i],
    title: 'No unfairplay model saved yet',
    hint: () => 'Open "Set up unfairplay" below and run setup once with any installed iPhone & iPad app from the same Apple ID that bought this .ipa.',
  },
  {
    code: 'UNFAIRPLAY_MODEL_PERMISSIONS',
    test: [/must not be accessible by group or other users/i, /model directory must be mode 0700 or stricter/i, /model directory path is not a private directory/i],
    title: 'unfairplay refuses a model file that other users can read',
    hint: () => `Model files hold FairPlay key material, so the tool requires private permissions. Run: chmod 700 "${MODELS_DIR}" && chmod 600 "${MODELS_DIR}"/*.bin`,
  },
  {
    code: 'UNFAIRPLAY_MODEL_AMBIGUOUS',
    test: [/multiple (enrollment )?models (that )?decode SINF/i, /registry has multiple models that decode/i],
    title: 'More than one saved model fits this .ipa',
    hint: () => 'Choose one specific model under "Decrypt model" instead of "Use the newest saved model".',
  },
  {
    code: 'UNFAIRPLAY_MODEL_MISMATCH',
    test: MODEL_MISMATCH_RES,
    title: 'This model does not cover the Apple ID that bought this .ipa',
    hint: ({ modelChosen }) => (modelChosen
      ? 'The chosen model cannot unlock this file\'s licence. Switch "Decrypt model" to "Use the newest saved model" so unfairplay tries every saved model, or run setup with an app installed from the Apple ID that downloaded this .ipa.'
      : 'None of the saved models can unlock this file\'s licence. Run setup with an app installed from the Apple ID that downloaded this .ipa; the Mac\'s native App Store must be signed in to that account.'),
  },
  {
    code: 'UNFAIRPLAY_PLAINTEXT_MISMATCH',
    test: [/plaintext page hash mismatch/i, /validate plaintext hashes/i],
    title: 'The decrypted code failed Apple\'s own hash check',
    hint: () => 'Nothing was written. Usually the key does not belong to this download, or the .ipa is damaged. Try another saved model, or download the .ipa again.',
  },
  {
    code: 'UNFAIRPLAY_NO_SINF',
    test: [/IPA contains no SINF files/i, /IPA contains no supported SINF records/i, /has no declared or adjacent SINF/i, /IPA SINF member .* is missing/i],
    title: 'This .ipa has no FairPlay licence to decrypt with',
    hint: () => 'It is not an App Store download, or its licence files (SC_Info) were stripped, for example by an earlier decrypt with --strip-account-data. Use the original store download.',
  },
  {
    code: 'UNFAIRPLAY_NOT_ENCRYPTED',
    test: [/IPA contains no supported encrypted Mach-O images/i, /encrypted image inventory is empty/i],
    title: 'Nothing in this .ipa is FairPlay-encrypted',
    hint: () => 'It is probably already decrypted; use it as it is.',
  },
  {
    code: 'UNFAIRPLAY_UNSUPPORTED_BINARY',
    test: [/needs a generic arm64 slice/i, /unsupported encrypted Mach-O architecture or cryptid/i],
    title: 'unfairplay does not support this app\'s binary',
    hint: () => 'It only handles generic arm64 apps; 32-bit and arm64e-only builds are refused. Use the Frida engine on a device instead.',
  },
  {
    code: 'UNFAIRPLAY_INVALID_IPA',
    test: [/input must be an IPA/i, /IPA must contain exactly one top-level Payload app/i, /unsafe IPA member/i, /duplicate (or case-colliding )?IPA member/i],
    title: 'unfairplay cannot read this file as an .ipa',
    hint: () => 'Choose the original store download; a renamed or repacked archive may be refused.',
  },
];

function decryptFailure(output, { modelChosen = false } = {}) {
  const rule = FAILURE_RULES.find((r) => r.test.some((re) => re.test(output)));
  if (rule) return new AppError(rule.code, rule.title, rule.hint({ modelChosen }), output);
  return new AppError(
    'UNFAIRPLAY_DECRYPT_FAILED',
    'unfairplay could not decrypt this file',
    'Run "unfairplay doctor" to check enrollment, and "unfairplay setup --app <installed app> --ipa <this file>" if the model needs to be recovered or does not cover this account. Read the raw output below.',
    output,
  );
}

// Dry run: decrypts without keeping plaintext, to check a file is decryptable
// before committing to a full run. Takes about as long as a real decrypt, so
// it is offered on request, not run before every decrypt.
async function verifyIpa(ipaPath, { signal, modelPath } = {}, deps = defaults) {
  await requireAvailable(deps);
  const args = ['verify', '--input', ipaPath];
  if (modelPath) args.push('--model', modelPath);
  const res = await deps.run(resolveBin(), args, { signal });
  const output = `${res.stdout}\n${res.stderr}`.trim();
  if (res.code !== 0) throw decryptFailure(output, { modelChosen: Boolean(modelPath) });
  return { ok: true, output };
}

// The model to preselect: the last one used if it still exists, else ''
// ("Use the newest saved model", unfairplay's own default).
function pickModel(models, lastUsed) {
  return lastUsed && models.some((m) => m.path === lastUsed) ? lastUsed : '';
}

module.exports = {
  available, doctor, setupCommand, requireAvailable, decryptIpa, verifyIpa,
  openAppStore, listInstalledIOSApps, runSetupElevated, listModels,
  setUnfairplayPath, getUnfairplayPath, resolveBin, DEFAULT_LOCAL_BIN,
  decryptFailure, pickModel, encryptedBinaries,
};
