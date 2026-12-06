'use strict';
const { app, BrowserWindow, ipcMain, dialog, shell, Menu, nativeTheme, safeStorage } = require('electron');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { fixPath } = require('./src/fixPath');
fixPath();

const { createLogger, maskEmail } = require('./src/logger');
const { isTrustedSender } = require('./src/ipcGuard');
const { explain, AppError } = require('./src/errors');
const { checkEnvironment } = require('./src/system');
const profiles = require('./src/profiles');
const identities = require('./src/identities');
const ipa = require('./src/ipa');
const signer = require('./src/signer');
const devices = require('./src/devices');
const dummy = require('./src/dummy');
const pipeline = require('./src/pipeline');
const appstoreLib = require('./src/appstore');
const decrypt = require('./src/decrypt');
const unfairplay = require('./src/unfairplay');
const explorer = require('./src/explorer');
const analyze = require('./src/analyze');
const xcodeTeams = require('./src/xcodeTeams');
const settings = require('./src/settings');

const RENDERER_PAGE = path.join(__dirname, 'renderer', 'index.html');
const settingsFile = () => path.join(app.getPath('userData'), 'settings.json');

const ALLOWED_LINKS = new Set([
  'https://developer.apple.com/account/resources/profiles/list',
  'https://developer.apple.com/account/resources/certificates/list',
  'https://developer.apple.com/documentation/xcode/distributing-your-app-to-registered-devices',
  'https://github.com/mirfansulaiman',
]);

let win = null;
let log = null;
let busy = null; // name of the running operation, or null
let controller = null;
let lastSign = null; // result of the last successful signing, used by install
let explorerSession = null; // { root, ipaPath, dirty } for the one open Explore session
const profileCache = new Map();
const targetCache = new Map();

function send(channel, payload) {
  if (win && !win.isDestroyed()) win.webContents.send(channel, payload);
}

// Every handler returns { ok, data } or { ok: false, error } so the renderer never sees a stack.
function handle(channel, fn, { exclusive = null } = {}) {
  ipcMain.handle(channel, async (event, arg) => {
    if (!isTrustedSender(event.senderFrame, RENDERER_PAGE)) {
      log.warn(`${channel}: rejected IPC from untrusted frame`);
      return { ok: false, error: { code: 'FORBIDDEN', title: 'Request refused', hint: '', detail: '' } };
    }
    if (exclusive && busy) {
      return { ok: false, error: { code: 'BUSY', title: 'Another operation is running', hint: `Wait for "${busy}" to finish, or cancel it.`, detail: '' } };
    }
    if (exclusive) busy = exclusive;
    try {
      return { ok: true, data: await fn(arg || {}) };
    } catch (err) {
      if (err && err.cancelled) return { ok: false, error: { code: 'CANCELLED', title: 'Cancelled', hint: '', detail: '' } };
      const e = explain(err);
      log.error(`${channel}: ${e.title}${e.detail ? ` | ${e.detail.split('\n')[0]}` : ''}`);
      return { ok: false, error: e };
    } finally {
      if (exclusive) { busy = null; controller = null; }
    }
  });
}

const isStr = (v, max = 4096) => typeof v === 'string' && v.length > 0 && v.length <= max;

function createWindow() {
  win = new BrowserWindow({
    width: 1100,
    height: 720,
    minWidth: 800,
    minHeight: 560,
    title: 'IPA Swissknife',
    backgroundColor: nativeTheme.shouldUseDarkColors ? '#090A0F' : '#F4F5F8',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  win.webContents.on('will-navigate', (e) => e.preventDefault());
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.loadFile(RENDERER_PAGE);
}

function buildMenu() {
  const isMac = process.platform === 'darwin';
  const template = [
    ...(isMac ? [{ role: 'appMenu' }] : []),
    {
      label: 'File',
      submenu: [
        { label: 'Open .ipa…', accelerator: 'CmdOrCtrl+O', click: () => send('menu:open-ipa') },
        { label: 'Import Provisioning Profile…', accelerator: 'CmdOrCtrl+Shift+I', click: () => send('menu:import-profile') },
        { type: 'separator' },
        isMac ? { role: 'close' } : { role: 'quit' },
      ],
    },
    { role: 'editMenu' },
    {
      label: 'Go',
      submenu: [
        { label: 'Sign', accelerator: 'CmdOrCtrl+1', click: () => send('menu:view', 'sign') },
        { label: 'Explore', accelerator: 'CmdOrCtrl+2', click: () => send('menu:view', 'explore') },
        { label: 'Analyze', accelerator: 'CmdOrCtrl+3', click: () => send('menu:view', 'analyze') },
        { label: 'Install', accelerator: 'CmdOrCtrl+4', click: () => send('menu:view', 'install') },
        { label: 'Activity', accelerator: 'CmdOrCtrl+5', click: () => send('menu:view', 'activity') },
      ],
    },
    { role: 'viewMenu' },
    { role: 'windowMenu' },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

function registerHandlers() {
  handle('env:check', async () => ({ ...(await checkEnvironment()), steps: signer.STEPS }));

  handle('profiles:list', async () => {
    const res = await profiles.listProfiles();
    profileCache.clear();
    res.profiles.forEach((p) => profileCache.set(p.uuid, p));
    return res;
  });

  handle('profiles:import', async () => {
    const pick = await dialog.showOpenDialog(win, {
      title: 'Import provisioning profile',
      properties: ['openFile'],
      filters: [{ name: 'Provisioning profile', extensions: ['mobileprovision', 'provisionprofile'] }],
    });
    if (pick.canceled || !pick.filePaths[0]) return { canceled: true };
    const p = await profiles.importProfile(pick.filePaths[0]);
    profileCache.set(p.uuid, p);
    log.info(`Imported profile ${p.name} (${p.uuid})`);
    return { profile: p };
  });

  handle('profiles:reveal', () => { shell.openPath(profiles.importDir()); return {}; });

  handle('identities:list', () => identities.listIdentities());

  handle('ipa:choose', async ({ multiple }) => {
    const properties = multiple ? ['openFile', 'multiSelections'] : ['openFile'];
    const pick = await dialog.showOpenDialog(win, { title: multiple ? 'Choose one or more .ipa files' : 'Choose an .ipa', properties, filters: [{ name: 'iOS app', extensions: ['ipa'] }] });
    return pick.canceled ? { canceled: true } : { path: pick.filePaths[0], paths: pick.filePaths };
  });

  handle('ipa:inspect', async ({ ipaPath }) => {
    if (!isStr(ipaPath) || !ipaPath.toLowerCase().endsWith('.ipa')) {
      throw new AppError('INVALID_IPA', 'Not an .ipa file', 'Choose a file that ends in .ipa.', String(ipaPath || '').slice(0, 300));
    }
    log.info(`Inspecting ${ipaPath}`);
    return ipa.inspectIpa(ipaPath, { workRoot: os.tmpdir() });
  });

  handle('output:choose', async ({ suggested }) => {
    const pick = await dialog.showSaveDialog(win, {
      title: 'Save signed .ipa',
      defaultPath: isStr(suggested) ? suggested : 'signed.ipa',
      filters: [{ name: 'iOS app', extensions: ['ipa'] }],
    });
    return pick.canceled ? { canceled: true } : { path: pick.filePath };
  });

  handle('sign:start', async (a) => {
    if (!isStr(a.ipaPath) || !isStr(a.outputPath) || !isStr(a.identitySha1, 64) || !isStr(a.profileUuid, 64)) {
      throw new Error('Missing input: choose an .ipa, a certificate, a profile and an output file.');
    }
    const ids = await identities.listIdentities();
    const identity = ids.find((i) => i.sha1 === a.identitySha1);
    const profile = profileCache.get(a.profileUuid) || (await profiles.listProfiles()).profiles.find((p) => p.uuid === a.profileUuid);
    controller = new AbortController();
    const result = await signer.signIpa({
      ipaPath: a.ipaPath,
      outputPath: a.outputPath,
      identity,
      profile,
      newBundleId: typeof a.newBundleId === 'string' ? a.newBundleId : '',
      displayName: typeof a.displayName === 'string' ? a.displayName : '',
      removeExtensions: Boolean(a.removeExtensions),
      workRoot: os.tmpdir(),
      signal: controller.signal,
      onProgress: (p) => send('sign:progress', p),
      log,
    });
    lastSign = { ...result, profile };
    return result;
  }, { exclusive: 'Signing' });

  handle('sign:cancel', () => { if (controller) controller.abort(); return {}; });

  handle('targets:list', async () => {
    const out = { simulators: [], devices: [], errors: [] };
    try { out.simulators = await devices.listSimulators(); } catch (e) { out.errors.push(`Simulators: ${explain(e).title}`); }
    try { out.devices = await devices.listDevices(); } catch (e) { out.errors.push(`Devices: ${explain(e).title}`); }
    targetCache.clear();
    [...out.simulators, ...out.devices].forEach((t) => targetCache.set(t.id, t));
    return out;
  });

  // Installs the file the user names, which may be one signed elsewhere. Its own
  // embedded profile, not any profile chosen in this window, decides device eligibility.
  handle('install:run', async ({ targetId, ipaPath }) => {
    if (!isStr(ipaPath) || !ipaPath.toLowerCase().endsWith('.ipa')) {
      throw new AppError('INVALID_IPA', 'Not an .ipa file', 'Choose the signed .ipa to install.');
    }
    const target = targetCache.get(targetId);
    if (!target) throw new Error('Target not found. Refresh the list and choose again.');
    const insp = await ipa.inspectIpa(ipaPath, { workRoot: os.tmpdir() });
    const profile = await ipa.embeddedProfile(ipaPath, insp.appDirName);
    controller = new AbortController();
    log.info(`Installing ${ipaPath} on ${target.label}`);
    return devices.installIpa({ target, ipaPath, app: insp, profile, signal: controller.signal, log });
  }, { exclusive: 'Install' });

  // Deletion is confirmed here, in the main process, with the safe choice as the default.
  async function confirm({ message, detail, action }) {
    const r = await dialog.showMessageBox(win, {
      type: 'warning', buttons: ['Cancel', action], defaultId: 0, cancelId: 0, message, detail, noLink: true,
    });
    return r.response === 1;
  }

  handle('profiles:delete', async ({ uuid }) => {
    const p = profileCache.get(uuid);
    if (!p) throw new Error('Profile not found. Rescan and choose again.');
    const ok = await confirm({
      message: `Move the profile "${p.name}" to the Trash?`,
      detail: `It allows ${p.bundlePattern}. The profile stays valid at Apple, so you can recreate or re-download it. Apps already signed with it keep working.`,
      action: 'Move to Trash',
    });
    if (!ok) return { canceled: true };
    const removed = await profiles.deleteProfile(uuid, { trash: (f) => shell.trashItem(f) });
    profileCache.delete(uuid);
    log.info(`Moved profile ${p.name} to the Trash (${removed.length} file${removed.length === 1 ? '' : 's'})`);
    return { removed: removed.length };
  }, { exclusive: 'Deleting a profile' });

  handle('identities:delete', async ({ sha1 }) => {
    const id = (await identities.listIdentities()).find((i) => i.sha1 === sha1);
    if (!id) throw new Error('Certificate not found. Rescan and choose again.');
    const ok = await confirm({
      message: `Delete the certificate "${id.name}" from this Mac?`,
      detail: 'This removes the certificate and its private key from your login keychain, and it cannot be undone. Apps signed with it keep working, but you can no longer sign with it, and profiles made for it stop being usable. It is not revoked at Apple: do that in Xcode, Settings, Accounts, Manage Certificates.',
      action: 'Delete certificate',
    });
    if (!ok) return { canceled: true };
    await identities.deleteIdentity(sha1);
    log.info(`Deleted certificate ${id.name} from the keychain`);
    return { deleted: id.name };
  }, { exclusive: 'Deleting a certificate' });

  // Placeholder app: Xcode, signed in by the user, creates the App ID, certificate and profile.
  handle('dummy:teams', async () => {
    const [teams, devs] = await Promise.all([
      xcodeTeams.listTeams(),
      devices.listDevices().catch(() => []),
    ]);
    return {
      teams: teams.map((t) => ({ ...t, suggestedBundleId: dummy.suggestBundleId(t.teamId) })),
      devices: devs.filter((d) => d.connected && d.udid).map((d) => ({ udid: d.udid, label: d.label })),
    };
  });

  handle('dummy:create', async ({ teamId, bundleId, deviceUdid, replace }) => {
    controller = new AbortController();
    const result = await dummy.createDummy({
      teamId,
      bundleId,
      deviceUdid: isStr(deviceUdid, 64) ? deviceUdid : '',
      replace: replace === true,
      trash: (file) => shell.trashItem(file),
      workRoot: os.tmpdir(),
      signal: controller.signal,
      onProgress: (p) => send('dummy:progress', p),
      log,
    });
    log.info(`Placeholder ready: ${result.bundleId}${result.reused ? ' (reused)' : ''}`);
    return result;
  }, { exclusive: 'Placeholder app' });

  // Xcode's run-on-device sequence: profile, sign, install.
  handle('pipeline:run', async (a) => {
    if (!isStr(a.ipaPath) || !isStr(a.outputPath)) throw new Error('Choose an .ipa and an output file.');
    const target = targetCache.get(a.targetId);
    if (!target) throw new Error('Target not found. Refresh the list and choose again.');
    controller = new AbortController();
    return pipeline.provisionSignInstall({
      ipaPath: a.ipaPath,
      outputPath: a.outputPath,
      teamId: a.teamId,
      bundleId: a.bundleId,
      target,
      displayName: typeof a.displayName === 'string' ? a.displayName : '',
      removeExtensions: Boolean(a.removeExtensions),
      replace: a.replace === true,
      trash: (file) => shell.trashItem(file),
      workRoot: os.tmpdir(),
      signal: controller.signal,
      onProgress: (p) => send('pipeline:progress', p),
      log,
    });
  }, { exclusive: 'Provision, sign and install' });

  // App Store: sign-in, search and download through the bundled helper. The session
  // is sealed on disk with a key that only exists as OS-encrypted ciphertext.
  let store = null;
  let storeInit = null;
  const sessionDir = () => path.join(app.getPath('userData'), 'appstore');
  const getStore = async () => {
    if (!store) {
      // Guards against two IPC calls racing to build the store concurrently:
      // the second awaits the first's in-flight init instead of starting its own.
      if (!storeInit) {
        storeInit = (async () => {
          const key = await appstoreLib.loadSessionKey({ dir: sessionDir(), safeStorage, log });
          // __dirname inside a packaged app points into app.asar, a single file
          // spawn() cannot exec from. The helper is unpacked at build time
          // (--asar.unpackDir=bin), so redirect to its real path on disk; this
          // is a no-op when running unpackaged from source, where no "app.asar"
          // substring is present.
          const helperPath = path.join(__dirname, 'bin', 'appstore-helper').replace(`${path.sep}app.asar${path.sep}`, `${path.sep}app.asar.unpacked${path.sep}`);
          return appstoreLib.createAppStore({ helperPath, stateDir: sessionDir(), key, log });
        })();
      }
      store = await storeInit;
    }
    return store;
  };
  const downloadDir = () => path.join(app.getPath('documents'), 'IPA-Swissknife', 'Downloads');

  handle('appstore:status', async () => (await getStore()).status());
  handle('appstore:login', async (a) => {
    const res = await (await getStore()).login({ email: a.email, password: a.password, code: a.code });
    log.info(`App Store: signed in as ${maskEmail(res.email)}`);
    return res;
  }, { exclusive: 'App Store sign-in' });
  handle('appstore:logout', async () => {
    const res = await (await getStore()).logout();
    log.info('App Store: session terminated and sealed files removed');
    return res;
  });
  handle('appstore:search', async (a) => {
    const results = await (await getStore()).search({ term: a.term, limit: 25 });
    log.info(`App Store: searched "${a.term}", ${results.length} result${results.length === 1 ? '' : 's'}`);
    return results;
  });
  handle('appstore:versions', async (a) => (await getStore()).versions({ bundleId: a.bundleId }));
  handle('appstore:download', async (a) => {
    fs.mkdirSync(downloadDir(), { recursive: true });
    controller = new AbortController();
    log.info(`App Store: downloading ${a.bundleId}`);
    const res = await (await getStore()).download(
      { bundleId: a.bundleId, versionId: a.versionId, out: downloadDir() },
      { signal: controller.signal, onEvent: (p) => send('appstore:progress', p) },
    );
    log.info(`App Store: saved ${res.path}`);
    return res;
  }, { exclusive: 'App Store download' });
  app.on('before-quit', () => { if (store) store.close(); });

  // Alternate decrypt engine: this Mac's own native App Store enrollment, no
  // device or Frida involved. See src/unfairplay.js for what it needs and why
  // it cannot share the Acquire sign-in.
  const decryptedDir = () => path.join(app.getPath('documents'), 'IPA-Swissknife', 'Decrypted');
  handle('unfairplay:status', async () => {
    const avail = await unfairplay.available();
    if (!avail.ok) return { available: false, enrolled: false, models: [], selectedModel: '' };
    const [doc, models] = await Promise.all([unfairplay.doctor(), unfairplay.listModels()]);
    const selectedModel = unfairplay.pickModel(models, settings.readSettings(settingsFile()).unfairplayModel);
    return { available: true, enrolled: doc.ready, detail: doc.output, models, selectedModel };
  });
  handle('unfairplay:setupCommand', ({ appPath, ipaPath }) => ({ command: unfairplay.setupCommand({ appPath, ipaPath }) }));
  handle('unfairplay:getPath', () => unfairplay.getUnfairplayPath());
  handle('unfairplay:setPath', ({ unfairplayPath }) => {
    if (unfairplayPath != null && !isStr(unfairplayPath)) throw new AppError('INVALID_PATH', 'Not a path', 'Enter a path to the unfairplay binary, or clear the field to auto-detect.');
    settings.writeSettings(settingsFile(), { unfairplayPath: unfairplayPath || null });
    unfairplay.setUnfairplayPath(unfairplayPath);
    return unfairplay.getUnfairplayPath();
  });
  handle('unfairplay:openAppStore', () => unfairplay.openAppStore());
  handle('unfairplay:listInstalledApps', () => unfairplay.listInstalledIOSApps());
  handle('unfairplay:setup', async ({ appPath, ipaPath }) => {
    if (!isStr(appPath)) throw new AppError('INVALID_APP', 'Choose an installed app', 'Pick one of the apps listed.');
    controller = new AbortController();
    log.info(`Running unfairplay setup for ${appPath} (elevated)`);
    const res = await unfairplay.runSetupElevated({ appPath, ipaPath: isStr(ipaPath) ? ipaPath : undefined, signal: controller.signal });
    log.info(`unfairplay setup done: model ${res.model}${res.modelReused ? ' (reused)' : ''}, plaintext_verified=${res.plaintextVerified}`);
    return res;
  }, { exclusive: 'unfairplay setup' });
  handle('unfairplay:decrypt', async ({ ipaPath, modelPath }) => {
    if (!isStr(ipaPath) || !ipaPath.toLowerCase().endsWith('.ipa')) {
      throw new AppError('INVALID_IPA', 'Not an .ipa file', 'Choose the downloaded .ipa to decrypt.');
    }
    controller = new AbortController();
    log.info(`Decrypting ${ipaPath} with unfairplay`);
    const res = await unfairplay.decryptIpa({
      ipaPath,
      outputDir: decryptedDir(),
      modelPath: isStr(modelPath) ? modelPath : undefined,
      signal: controller.signal,
      onProgress: (p) => send('decrypt:progress', p),
      log,
    });
    settings.writeSettings(settingsFile(), { unfairplayModel: isStr(modelPath) ? modelPath : null });
    log.info(res.alreadyDecrypted ? `Already decrypted, nothing to do: ${ipaPath}` : `Decrypted: ${res.outputPath}`);
    return res;
  }, { exclusive: 'Decrypt' });
  handle('unfairplay:verify', async ({ ipaPath, modelPath }) => {
    if (!isStr(ipaPath) || !ipaPath.toLowerCase().endsWith('.ipa')) {
      throw new AppError('INVALID_IPA', 'Not an .ipa file', 'Choose the downloaded .ipa to check.');
    }
    controller = new AbortController();
    log.info(`Checking ${ipaPath} with unfairplay verify (dry run)`);
    const res = await unfairplay.verifyIpa(ipaPath, { modelPath: isStr(modelPath) ? modelPath : undefined, signal: controller.signal });
    log.info('unfairplay verify: decryptable with this model');
    return res;
  }, { exclusive: 'Decrypt' });

  // Decrypt a store download on a chosen jailbroken target; the result is kept.
  handle('decrypt:run', async ({ targetId, ipaPath }) => {
    if (!isStr(ipaPath) || !ipaPath.toLowerCase().endsWith('.ipa')) {
      throw new AppError('INVALID_IPA', 'Not an .ipa file', 'Choose the downloaded .ipa to decrypt.');
    }
    const target = targetCache.get(targetId);
    if (!target) throw new Error('Target not found. Refresh the list and choose again.');
    controller = new AbortController();
    log.info(`Decrypting ${ipaPath} on ${target.label}`);
    const res = await decrypt.decryptIpa({
      ipaPath,
      outputDir: decryptedDir(),
      target,
      workRoot: os.tmpdir(),
      signal: controller.signal,
      onProgress: (p) => send('decrypt:progress', p),
      log,
    });
    log.info(`Decrypted: ${res.outputPath} (${res.patched.length} patched, ${res.missing.length} still encrypted)`);
    return res;
  }, { exclusive: 'Decrypt' });

  // IPA Explorer: browse, preview, lightly edit, and repackage an .ipa's
  // contents. One session open at a time; opening another closes the first.
  const repackagedDir = () => path.join(app.getPath('documents'), 'IPA-Swissknife', 'Repackaged');

  handle('explorer:open', async ({ ipaPath }) => {
    if (!isStr(ipaPath) || !ipaPath.toLowerCase().endsWith('.ipa')) {
      throw new AppError('INVALID_IPA', 'Not an .ipa file', 'Choose an .ipa to explore.');
    }
    if (explorerSession) explorer.close(explorerSession.root);
    controller = new AbortController();
    log.info(`Exploring ${ipaPath}`);
    const root = await explorer.open(ipaPath, { workRoot: os.tmpdir(), signal: controller.signal });
    explorerSession = { root, ipaPath, dirty: false };
    return { ipaPath, ...explorer.listTree(root) };
  }, { exclusive: 'Explore' });

  function requireExplorerSession() {
    if (!explorerSession) throw new AppError('NO_EXPLORER_SESSION', 'No .ipa is open', 'Choose an .ipa in Explore first.');
    return explorerSession;
  }

  handle('explorer:tree', () => explorer.listTree(requireExplorerSession().root));

  handle('explorer:read', ({ relPath }) => explorer.read(requireExplorerSession().root, relPath));

  handle('explorer:write', async ({ relPath, content }) => {
    const session = requireExplorerSession();
    await explorer.write(session.root, relPath, content ?? '');
    session.dirty = true;
    log.info(`Explorer: saved ${relPath}`);
    return explorer.listTree(session.root);
  });

  handle('explorer:delete', ({ relPath }) => {
    const session = requireExplorerSession();
    if (!isStr(relPath)) throw new AppError('INVALID_PATH', 'Nothing chosen', 'Choose a file or folder first.');
    explorer.deleteEntry(session.root, relPath);
    session.dirty = true;
    log.info(`Explorer: deleted ${relPath}`);
    return explorer.listTree(session.root);
  });

  handle('explorer:add', async ({ destDir }) => {
    const session = requireExplorerSession();
    const pick = await dialog.showOpenDialog(win, { title: 'Add file', properties: ['openFile'] });
    if (pick.canceled || !pick.filePaths[0]) return { canceled: true };
    const relPath = explorer.addEntry(session.root, destDir || '', pick.filePaths[0]);
    session.dirty = true;
    log.info(`Explorer: added ${relPath}`);
    return explorer.listTree(session.root);
  });

  handle('explorer:repackage', async () => {
    const session = requireExplorerSession();
    controller = new AbortController();
    const baseName = path.basename(session.ipaPath, '.ipa');
    log.info(`Explorer: repackaging ${baseName}`);
    const outputPath = await explorer.repackage(session.root, repackagedDir(), baseName, { signal: controller.signal });
    log.info(`Explorer: wrote ${outputPath}`);
    return { outputPath };
  }, { exclusive: 'Explore' });

  // Static analysis: original heuristic checks loosely organised around MSTG's
  // own categories (trackers/secrets/network/permissions). See src/analyze.js
  // for why no third-party rule set was fetched or adapted.
  handle('analyze:run', async ({ ipaPath }) => {
    if (!isStr(ipaPath) || !ipaPath.toLowerCase().endsWith('.ipa')) {
      throw new AppError('INVALID_IPA', 'Not an .ipa file', 'Choose an .ipa to analyze.');
    }
    controller = new AbortController();
    log.info(`Analyzing ${ipaPath}`);
    const res = await analyze.run(ipaPath, {
      workRoot: os.tmpdir(),
      signal: controller.signal,
      onProgress: (p) => send('analyze:progress', p),
    });
    log.info(`Analyze: ${res.summary.total} finding(s) (${Object.entries(res.summary.bySeverity).map(([k, v]) => `${v} ${k}`).join(', ') || 'none'})`);
    return res;
  }, { exclusive: 'Analyze' });

  handle('log:get', () => ({ entries: log.entries(), file: path.join(app.getPath('logs'), 'ipa-swissknife.log') }));

  // Clears the Activity view only; the append-only file on disk is untouched.
  handle('log:clear', () => { log.clear(); return {}; });

  handle('log:save', async () => {
    const pick = await dialog.showSaveDialog(win, { title: 'Save log', defaultPath: 'ipa-swissknife-log.txt' });
    if (pick.canceled) return { canceled: true };
    fs.writeFileSync(pick.filePath, log.text());
    return { path: pick.filePath };
  });

  handle('path:reveal', ({ target }) => {
    if (isStr(target) && fs.existsSync(target)) shell.showItemInFolder(target);
    return {};
  });

  handle('link:open', ({ url }) => {
    if (!ALLOWED_LINKS.has(url)) throw new Error('That link is not on the allowed list.');
    shell.openExternal(url);
    return {};
  });

  handle('theme:set', ({ mode }) => {
    if (!['system', 'light', 'dark'].includes(mode)) throw new Error('Unknown theme');
    nativeTheme.themeSource = mode;
    return {};
  });
}

app.whenReady().then(() => {
  log = createLogger({
    file: path.join(app.getPath('logs'), 'ipa-swissknife.log'),
    onEntry: (e) => send('log:entry', e),
  });
  log.info(`IPA Swissknife started on ${process.platform} ${os.release()}`);
  unfairplay.setUnfairplayPath(settings.readSettings(settingsFile()).unfairplayPath);
  app.setAboutPanelOptions({ copyright: '© 2026 github.com/mirfansulaiman' });
  registerHandlers();
  buildMenu();
  createWindow();
  app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
});

module.exports = { getWindow: () => win };

// Closing the window while a job runs cancels it so no work folder is left behind.
app.on('before-quit', () => {
  if (controller) controller.abort();
  if (explorerSession) explorer.close(explorerSession.root);
});
app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });
