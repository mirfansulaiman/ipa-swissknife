'use strict';
// End-to-end check that drives the real window: choose an .ipa, sign it, try an install,
// and save screenshots. Run with:  SMOKE_OUT=<dir> npx electron scripts/smoke.js
// The keychain and profile store are replaced with an ad-hoc identity and a synthetic
// profile, and the file dialogs return fixture paths, so no real credentials are used.
const { app, dialog, nativeTheme } = require('electron');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const helpers = require('../tests/helpers');
const identities = require('../src/identities');
const profiles = require('../src/profiles');

const outDir = process.env.SMOKE_OUT;
if (!outDir) { console.error('Set SMOKE_OUT to an output folder'); process.exit(2); }
fs.mkdirSync(outDir, { recursive: true });

const root = helpers.tmpDir();
helpers.buildFixtureApp(root, { bundleId: 'com.example.fixture' });
const ipaPath = path.join(root, 'Fixture.ipa');
execFileSync('zip', ['-qry', ipaPath, 'Payload'], { cwd: root });
const signedPath = path.join(root, 'Fixture-signed.ipa');
const fake = helpers.fakeProfile();

identities.listIdentities = async () => [{ ...helpers.adhoc, kind: 'development', name: 'Smoke Ad-hoc (TEST)', expiresAt: new Date(Date.now() + 300 * 86400000) }];
profiles.listProfiles = async () => ({ profiles: [fake], unreadable: [], dirs: [] });
dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [ipaPath] });
dialog.showSaveDialog = async () => ({ canceled: false, filePath: signedPath });

// Xcode itself is replaced: the placeholder flow returns the synthetic profile and identity.
require('../src/dummy').createDummy = async ({ teamId, bundleId }) => new Promise((r) => setTimeout(r, 1500)).then(() => ({
  bundleId, teamId, reused: false, profileUuid: fake.uuid, profileName: fake.name, profileType: 'development',
  expiresAt: fake.expiresAt, identitySha1: '-', identityName: 'Smoke Ad-hoc (TEST)',
}));

const main = require('../main');
const report = { consoleErrors: [], steps: {} };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function shot(win, name) {
  const img = await win.webContents.capturePage();
  fs.writeFileSync(path.join(outDir, `${name}.png`), img.toPNG());
}

app.whenReady().then(async () => {
  let win;
  while (!(win = main.getWindow())) await sleep(100);
  win.webContents.on('console-message', (e) => {
    if (e.level === 'error' || e.level === 'warning') report.consoleErrors.push(e.message);
  });
  const ev = (js) => win.webContents.executeJavaScript(js);
  const waitFor = async (js, ms = 20000) => {
    const end = Date.now() + ms;
    while (Date.now() < end) { if (await ev(js)) return true; await sleep(150); }
    return false;
  };

  await waitFor('document.readyState === "complete" && document.getElementById("env-line").textContent.length > 20');
  await waitFor('!document.getElementById("identity").disabled');
  report.steps.initial = await ev(`({
    env: document.getElementById('env-line').textContent,
    identityOptions: [...document.getElementById('identity').options].map(o => o.textContent),
    profileOptions: [...document.getElementById('profile').options].map(o => o.textContent),
    hint: document.getElementById('start-hint').textContent,
    startDisabled: document.getElementById('start').disabled,
  })`);

  // The page itself must never scroll, and only one region per view may scroll.
  const overflowProbe = `(() => {
    const doc = document.documentElement;
    const scrollers = [...document.querySelectorAll('.view:not([hidden]) *')].filter((e) => {
      const s = getComputedStyle(e);
      return /(auto|scroll)/.test(s.overflowY) && e.scrollHeight > e.clientHeight + 1;
    }).map((e) => e.id || e.className);
    return { pageScrolls: doc.scrollHeight > doc.clientHeight + 1 || document.body.scrollHeight > window.innerHeight + 1, scrollers,
      footVisible: (() => { const f = document.querySelector('.view:not([hidden]) .view-foot'); if (!f) return null; const r = f.getBoundingClientRect(); return r.bottom <= window.innerHeight + 1 && r.top >= 0; })() };
  })()`;

  win.setSize(1100, 720);
  report.steps.layoutEmpty = {};
  for (const v of ['acquire', 'sign', 'install', 'activity']) {
    await ev(`document.getElementById('nav-${v}').click()`);
    await sleep(v === 'acquire' ? 600 : 150);
    report.steps.layoutEmpty[v] = await ev(overflowProbe);
    if (v === 'acquire') {
      await shot(win, '00-acquire');
      report.steps.acquire = await ev(`({
        passwordMasked: document.getElementById('acq-password').type === 'password',
        codeHiddenUntilNeeded: document.getElementById('acq-code-row').hidden && getComputedStyle(document.getElementById('acq-code-row')).display === 'none',
        inputStyled: getComputedStyle(document.getElementById('acq-email')).borderTopWidth !== '0px' && getComputedStyle(document.getElementById('acq-password')).borderTopWidth !== '0px',
        searchLocked: document.getElementById('acq-search-card').disabled,
        downloadLocked: document.getElementById('acq-download').disabled,
        navState: document.getElementById('nav-acquire-state').textContent,
      })`);
    }
  }
  await ev("document.getElementById('nav-sign').click()");
  nativeTheme.themeSource = 'dark'; await sleep(400); await shot(win, '01-empty-dark');
  nativeTheme.themeSource = 'light'; await sleep(400); await shot(win, '02-empty-light');
  win.setSize(800, 560); await sleep(300); await shot(win, '03-narrow-light');
  win.setSize(1100, 720); nativeTheme.themeSource = 'dark'; await sleep(300);

  await ev("document.getElementById('choose-ipa').click()");
  await waitFor('document.getElementById("ipa-info").children.length > 0');
  report.steps.afterChoose = await ev(`({
    facts: document.getElementById('ipa-info').innerText,
    output: document.getElementById('output-path').value,
    startDisabled: document.getElementById('start').disabled,
    hint: document.getElementById('start-hint').textContent,
    profileNote: document.getElementById('profile-note').textContent,
  })`);

  await ev("document.getElementById('open-guide').click()");
  await waitFor('document.getElementById("dummy-team").options.length > 0 && !document.getElementById("dummy-team").disabled || !document.getElementById("quick-empty").hidden', 10000);
  await sleep(300); await shot(win, '04-guide-dialog');
  report.steps.guideOpen = await ev(`({
    open: document.getElementById('guide').open,
    teams: [...document.getElementById('dummy-team').options].map((o) => o.textContent.replace(/\\([A-Z0-9]{10}\\)/, '(TEAMID)')),
    noTeamBanner: !document.getElementById('quick-empty').hidden,
    bundle: document.getElementById('dummy-bundle').value.replace(/d[a-z0-9]{10}$/, 'd<team>'),
    createEnabled: !document.getElementById('dummy-create').disabled,
    note: document.getElementById('dummy-team-note').textContent,
  })`);
  // Placeholder flow end to end through the UI, with Xcode stubbed.
  if (report.steps.guideOpen.createEnabled) {
    await ev("document.getElementById('dummy-create').click()");
    await waitFor('document.getElementById("dummy-create").textContent === "Working…"', 5000);
    await sleep(200); await shot(win, '04c-working');
    report.steps.workingLayout = await ev(`(() => {
      const r = (id) => document.getElementById(id).getBoundingClientRect();
      const a = r('dummy-create'), b = r('dummy-reload');
      const overlap = !(a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top);
      return { overlap, createLabel: document.getElementById('dummy-create').textContent, bar: !document.getElementById('dummy-bar').hidden,
               status: document.getElementById('dummy-status').textContent, statusBelowButtons: r('dummy-status').top >= a.bottom };
    })()`);
    await waitFor('!document.getElementById("guide").open', 10000);
    await sleep(300);
    report.steps.placeholder = await ev(`({
      dialogClosed: !document.getElementById('guide').open,
      bundleFilled: document.getElementById('bundle-id').value.replace(/d[a-z0-9]{10}$/, 'd<team>'),
      result: document.getElementById('result').innerText,
      identity: document.getElementById('identity').selectedOptions[0].textContent,
      profile: document.getElementById('profile').selectedOptions[0].textContent,
    })`);
    await shot(win, '04b-placeholder-done');
    await ev(`(() => { const i = document.getElementById('bundle-id'); i.value = ''; i.dispatchEvent(new Event('input')); })()`);
  } else {
    await ev("document.getElementById('guide').close()");
  }

  // Delete flows. The confirmation dialog is stubbed: first Cancel, then confirm.
  let answers = [0, 1];
  dialog.showMessageBox = async (_w, o) => { report.steps.confirmText = report.steps.confirmText || o.message; return { response: answers.shift() ?? 0 }; };
  report.steps.deleteButtons = await ev(`({ profile: !document.getElementById('delete-profile').disabled, identity: !document.getElementById('delete-identity').disabled })`);
  const before = await ev("document.getElementById('result').innerText");
  await ev("document.getElementById('delete-profile').click()"); await sleep(500);
  report.steps.deleteCancelled = (await ev("document.getElementById('result').innerText")) === before;
  await ev("document.getElementById('delete-profile').click()");
  await waitFor('document.getElementById("result").innerText.includes("Trash")', 10000);
  report.steps.deleteProfile = await ev("document.getElementById('result').innerText");
  answers = [1];
  await ev("document.getElementById('delete-identity').click()");
  await waitFor('document.getElementById("result").innerText.length > 0 && !document.getElementById("result").innerText.includes("Trash")', 10000);
  report.steps.deleteIdentityBlocked = await ev("document.getElementById('result').innerText.split('\\n')[0]");
  await ev("document.getElementById('result').replaceChildren()");

  // Bundle ID outside the profile: the start should be explained, not silent.
  await ev(`(() => { const i = document.getElementById('bundle-id'); i.value = 'org.elsewhere.app'; i.dispatchEvent(new Event('input')); })()`);
  report.steps.mismatch = await ev("document.getElementById('assets-alert').innerText");
  await ev(`(() => { const i = document.getElementById('bundle-id'); i.value = 'com.example.renamed'; i.dispatchEvent(new Event('input')); })()`);

  await ev("document.getElementById('start').click()");
  await waitFor('document.getElementById("result").innerText.includes("Signed")', 60000);
  await sleep(500); await shot(win, '05-signed');
  report.steps.layoutSigned = await ev(overflowProbe);
  report.steps.navStates = await ev("[...document.querySelectorAll('.nav-item')].map(b => b.innerText.replace(/\\n/g, ' / '))");
  await ev("document.getElementById('nav-activity').click()"); await sleep(200);
  await shot(win, '05b-activity'); report.steps.layoutActivity = await ev(overflowProbe);
  await ev("document.getElementById('nav-install').click()"); await sleep(200);
  report.steps.signed = await ev(`({
    result: document.getElementById('result').innerText,
    steps: [...document.querySelectorAll('#steps li')].map(li => li.dataset.state),
    bar: document.querySelector('.bar').getAttribute('aria-valuenow'),
    installEnabled: !document.getElementById('install').disabled,
    targetOptions: document.getElementById('target').options.length,
    targetNote: document.getElementById('target-note').textContent,
  })`);
  report.steps.outputExists = fs.existsSync(signedPath);

  // The fixture is a macOS binary, so a simulator install must be blocked by the pre-checks.
  const hasTarget = await waitFor('!document.getElementById("target").disabled', 15000);
  if (hasTarget) {
    await ev("document.getElementById('install').click()");
    await waitFor('document.getElementById("checks").children.length > 0 || document.getElementById("target-note").textContent.includes("Installed")', 30000);
    await sleep(300); await shot(win, '06-install-checks');
    report.steps.install = await ev(`({ note: document.getElementById('target-note').textContent, checks: document.getElementById('checks').innerText })`);
  }

  // Hostile input through the real UI path: a text file renamed .ipa.
  const bad = path.join(root, 'bad.ipa');
  fs.writeFileSync(bad, 'this is not a zip');
  dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [bad] });
  await ev("document.getElementById('choose-ipa').click()");
  await waitFor('document.getElementById("ipa-status").classList.contains("err")', 10000);
  report.steps.badInput = await ev("document.getElementById('ipa-status').textContent");
  await shot(win, '07-bad-input');

  // Manual install: pick an already signed file, independent of the signing form.
  dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [signedPath] });
  await ev("document.getElementById('choose-install').click()");
  await waitFor('document.getElementById("install-note").textContent.includes("embedded profile")', 10000);
  report.steps.manualInstall = await ev(`({ path: document.getElementById('install-path').value, note: document.getElementById('install-note').textContent })`);
  await shot(win, '08-manual-install');

  // Keyboard reachability: every control is focusable and focus styles exist.
  report.steps.focusable = await ev(`[...document.querySelectorAll('button, input, select')].filter(e => !e.hidden && !e.disabled && e.tabIndex < 0).map(e => e.id || e.textContent)`);
  report.steps.logLines = await ev("document.getElementById('log').childElementCount");

  fs.writeFileSync(path.join(outDir, 'report.json'), JSON.stringify(report, null, 2));
  console.log(JSON.stringify(report, null, 2));
  app.exit(0);
}).catch((err) => { console.error('SMOKE FAILED', err); app.exit(1); });
