'use strict';
/* global signer */

const $ = (id) => document.getElementById(id);
const el = (tag, attrs = {}, ...kids) => {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else node.setAttribute(k, v);
  }
  kids.forEach((kid) => node.append(kid));
  return node;
};

const state = {
  env: null,
  identities: [],
  profiles: [],
  unreadable: [],
  ipaPath: '',
  ipa: null,
  outputPath: '',
  running: false,
  signed: null,
  installPath: '',
  view: 'sign',
  percent: 0,
  errors: 0,
  targets: { simulators: [], devices: [], errors: [] },
  steps: [],
};

const fmtDate = (d) => (d ? new Date(d).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : 'unknown');
const fmtSize = (n) => (n >= 1e9 ? `${(n / 1e9).toFixed(2)} GB` : `${(n / 1e6).toFixed(1)} MB`);

// ---------- Logging ----------
const MAX_LOG_NODES = 2000;
const LEVEL_LABEL = { info: 'INFO', warn: 'WARN', error: 'ERROR', tool: 'TOOL' };

function appendLog(entry) {
  const box = $('log');
  const line = el('div', { class: `l-${entry.level}` },
    el('span', { class: 'lv', text: LEVEL_LABEL[entry.level] || entry.level.toUpperCase() }),
    document.createTextNode(` ${new Date(entry.time).toLocaleTimeString()}  ${entry.message}`));
  box.append(line);
  while (box.childElementCount > MAX_LOG_NODES) box.firstElementChild.remove();
  if ($('follow').checked) box.scrollTop = box.scrollHeight;
  if (entry.level === 'error') { state.errors += 1; renderNav(); }
}

function logLocal(level, message) {
  appendLog({ time: new Date().toISOString(), level, message });
}

// Clears the view only; the append-only log file on disk is untouched.
async function clearActivityLog() {
  await signer.clearLog();
  $('log').replaceChildren();
  state.errors = 0;
  renderNav();
}

// ---------- Rendering helpers ----------
// Replaces a button's text but keeps its leading icon; textContent would
// delete the <svg> along with the old label.
function setButtonLabel(button, label) {
  const icon = button.querySelector(':scope > svg.icon');
  button.replaceChildren(...(icon ? [icon] : []), document.createTextNode(label));
}

function selected(id) {
  const sel = $(id);
  return sel.value ? sel.value : '';
}

function currentIdentity() {
  return state.identities.find((i) => i.sha1 === selected('identity')) || null;
}

function currentProfile() {
  return state.profiles.find((p) => p.uuid === selected('profile')) || null;
}

function effectiveBundleId() {
  return $('bundle-id').value.trim() || (state.ipa && state.ipa.bundleId) || '';
}

function matches(profile, id) {
  const p = profile.bundlePattern;
  if (!p || !id) return false;
  if (p === '*') return true;
  return p.endsWith('*') ? id.startsWith(p.slice(0, -1)) : p === id;
}

function setOptions(select, options, { placeholder, keep } = {}) {
  const prev = keep || select.value;
  select.replaceChildren();
  if (!options.length) {
    select.append(el('option', { value: '', text: placeholder || 'None available' }));
    select.disabled = true;
    return;
  }
  select.disabled = false;
  for (const o of options) {
    const opt = el('option', { value: o.value, text: o.label });
    if (o.disabled) opt.disabled = true;
    select.append(opt);
  }
  const wanted = options.find((o) => o.value === prev && !o.disabled);
  const first = wanted || options.find((o) => !o.disabled);
  select.value = first ? first.value : '';
}

function renderIdentities() {
  const opts = state.identities.map((i) => ({
    value: i.sha1,
    disabled: !i.valid,
    label: `${i.name}${i.valid ? '' : i.expired ? ' (expired)' : ' (not usable)'}`,
  }));
  setOptions($('identity'), opts, { placeholder: 'No signing certificates found' });
  renderIdentityNote();
}

function renderIdentityNote() {
  const id = currentIdentity();
  const note = $('identity-note');
  if (!state.identities.length) {
    note.textContent = 'No certificate with a private key is in this Mac\'s keychain. Create one in Xcode, then Rescan.';
  } else if (!id) {
    note.textContent = 'Every certificate found is expired or unusable.';
  } else {
    note.textContent = `${id.kind === 'distribution' ? 'Distribution' : id.kind === 'development' ? 'Development' : 'Signing'} certificate, expires ${fmtDate(id.expiresAt)}.`;
  }
}

function renderProfiles() {
  const id = currentIdentity();
  const bundleId = effectiveBundleId();
  const opts = state.profiles.map((p) => {
    let suffix = '';
    let disabled = false;
    if (p.expired) { suffix = ' (expired)'; disabled = true; }
    else if (id && p.certSha1s.length && !p.certSha1s.includes(id.sha1)) { suffix = ' (other certificate)'; disabled = true; }
    return { value: p.uuid, disabled, label: `${p.name} - ${p.type}${suffix}`, p };
  });
  // Profiles that fit the app float to the top so the right one is usually preselected.
  opts.sort((a, b) => {
    const am = !a.disabled && matches(a.p, bundleId) ? 0 : a.disabled ? 2 : 1;
    const bm = !b.disabled && matches(b.p, bundleId) ? 0 : b.disabled ? 2 : 1;
    return am - bm;
  });
  setOptions($('profile'), opts, { placeholder: 'No profiles found' });
  renderProfileNote();
}

function renderProfileNote() {
  const note = $('profile-note');
  const alert = $('assets-alert');
  const p = currentProfile();
  const usable = state.profiles.filter((x) => !x.expired);
  alert.hidden = true;
  alert.replaceChildren();

  if (!state.profiles.length) {
    note.textContent = '';
    alert.hidden = false;
    alert.append(el('strong', { text: 'No provisioning profile found. ' }), document.createTextNode('Open the profile guide to create one and import it.'));
  } else if (!usable.length) {
    note.textContent = '';
    alert.hidden = false;
    alert.append(el('strong', { text: 'Every profile has expired. ' }), document.createTextNode('Regenerate one in the Apple Developer portal and import it.'));
  } else if (p) {
    const bits = [`${p.type} profile`, `team ${p.teamId}`, `allows ${p.bundlePattern}`];
    bits.push(p.state === 'expiring' ? `expires in ${p.daysLeft} days` : `expires ${fmtDate(p.expiresAt)}`);
    if (p.type === 'development' || p.type === 'ad-hoc') bits.push(`${p.devices.length} devices`);
    note.textContent = bits.join(', ');
    const bundleId = effectiveBundleId();
    if (bundleId && !matches(p, bundleId)) {
      alert.hidden = false;
      alert.append(el('strong', { text: 'Bundle ID does not match. ' }), document.createTextNode(`This profile allows "${p.bundlePattern}" but the app uses ${bundleId}. Enter a new bundle ID that matches, or pick another profile.`));
    } else if (p.state === 'expiring') {
      alert.hidden = false;
      alert.append(el('strong', { text: 'Profile expires soon. ' }), document.createTextNode('Signed apps stop launching after the expiry date.'));
    }
  } else {
    note.textContent = 'No profile fits the selected certificate. Import one made with it.';
  }
  if (state.unreadable.length) {
    note.textContent += `${note.textContent ? ' ' : ''}${state.unreadable.length} profile file(s) could not be read.`;
  }
}

function renderIpa() {
  const dl = $('ipa-info');
  dl.replaceChildren();
  if (!state.ipa) { dl.hidden = true; return; }
  const i = state.ipa;
  const rows = [
    ['App', i.name || 'unnamed'],
    ['Bundle ID', i.bundleId, true],
    ['Version', `${i.version} (${i.build})`],
    ['Built for', { IOSSIMULATOR: 'iOS Simulator', IOS: 'iOS devices', MACOS: 'macOS (not an iOS build)' }[i.platform] || i.platform || 'unknown'],
    ['Minimum iOS', i.minOS || 'unknown'],
    ['Size', fmtSize(i.sizeBytes)],
    ['Extensions', i.extensions.length ? `${i.extensions.length}${i.hasWatch ? ' and a Watch app' : ''}` : i.hasWatch ? 'Watch app' : 'none'],
  ];
  for (const [k, v, mono] of rows) {
    dl.append(el('div', mono ? { class: 'wide' } : {}, el('dt', { text: k }), el('dd', mono ? { class: 'mono', text: v } : { text: v })));
  }
  dl.hidden = false;
  $('bundle-id').placeholder = i.bundleId;
  if (i.hasWatch || i.extensions.length) $('remove-ext').title = 'This app has extensions that need their own profile entries.';
}

function missingList() {
  const missing = [];
  if (!state.env || !state.env.supported) missing.push('Xcode tools');
  if (!state.ipa) missing.push('an .ipa');
  if (!currentIdentity()) missing.push('a usable certificate');
  if (!currentProfile()) missing.push('a valid profile');
  if (!state.outputPath) missing.push('an output file');
  return missing;
}

function updateStart() {
  const missing = missingList();
  $('start').disabled = state.running || missing.length > 0;
  $('start').hidden = state.running;
  $('cancel').hidden = !state.running;
  $('start-hint').textContent = state.running ? 'Signing in progress.' : missing.length ? `Still needed: ${missing.join(', ')}.` : 'Ready to sign.';
  $('delete-profile').disabled = state.running || !currentProfile();
  $('delete-identity').disabled = state.running || !currentIdentity();
  renderNav();
}

function setRunning(on) {
  state.running = on;
  for (const id of ['choose-ipa', 'choose-install', 'identity', 'profile', 'import-profile', 'bundle-id', 'display-name', 'remove-ext', 'choose-output', 'rescan', 'refresh-targets']) {
    $(id).disabled = on;
  }
  updateInstall();
  updateStart();
}

// ---------- Steps and progress ----------
function renderSteps() {
  const ol = $('steps');
  ol.replaceChildren();
  state.steps.forEach((name, idx) => {
    ol.append(el('li', { 'data-state': 'waiting', 'data-index': String(idx) }, el('span', { text: name }), el('span', { class: 'state', text: 'waiting' })));
  });
}

function onProgress(p) {
  state.percent = p.percent;
  const bar = document.querySelector('.bar');
  bar.setAttribute('aria-valuenow', String(p.percent));
  $('bar-fill').style.width = `${p.percent}%`;
  $('bar-fill').classList.toggle('failed', p.status === 'failed');
  $('progress-message').textContent = p.message || '';
  const items = [...$('steps').children];
  if (p.status === 'running') {
    items.forEach((li, idx) => {
      const s = idx < p.stepIndex ? 'done' : idx === p.stepIndex ? 'running' : 'waiting';
      li.dataset.state = s;
      li.lastChild.textContent = s;
    });
  } else if (p.status === 'done') {
    items.forEach((li) => { li.dataset.state = 'done'; li.lastChild.textContent = 'done'; });
  } else {
    const active = items.find((li) => li.dataset.state === 'running');
    if (active) { active.dataset.state = 'failed'; active.lastChild.textContent = p.status; }
  }
  renderNav();
}

function showError(target, error) {
  const logButton = el('button', { type: 'button', text: 'View log' });
  logButton.addEventListener('click', () => showView('activity'));
  target.replaceChildren(
    el('p', { class: 'result-title bad', text: error.title || 'Something went wrong' }),
    ...(error.hint ? [el('p', { class: 'result-hint', text: error.hint })] : []),
    ...(error.detail ? [el('details', {}, el('summary', { text: 'Technical details' }), el('pre', { text: error.detail }))] : []),
    el('div', { class: 'row' }, logButton),
  );
}

function showSuccess(result) {
  const box = $('result');
  const reveal = el('button', { type: 'button', text: 'Show in Finder' });
  reveal.addEventListener('click', () => signer.reveal({ target: result.outputPath }));
  const next = el('button', { type: 'button', class: 'primary', text: 'Install…' });
  next.addEventListener('click', () => showView('install'));
  box.replaceChildren(
    el('p', { class: 'result-title ok', text: `Signed ${result.displayName || result.bundleId} in ${(result.durationMs / 1000).toFixed(1)} s` }),
    el('p', { class: 'result-path', text: result.outputPath }),
    ...result.warnings.map((w) => el('p', { class: 'warn-line', text: w })),
    el('div', { class: 'row' }, next, reveal),
  );
}

// ---------- Views and sidebar ----------
const VIEWS = ['acquire', 'sign', 'explore', 'analyze', 'install', 'activity'];

function showView(name) {
  if (!VIEWS.includes(name)) return;
  for (const v of VIEWS) {
    $(`view-${v}`).hidden = v !== name;
    const item = $(`nav-${v}`);
    if (v === name) item.setAttribute('aria-current', 'page');
    else item.removeAttribute('aria-current');
  }
  state.view = name;
  try { localStorage.setItem('view', name); } catch { /* storage unavailable */ }
  if (name === 'acquire') { loadAcquire(); acqRefreshTargets(); }
  if (name === 'activity') $('log').scrollTop = $('log').scrollHeight;
}

// Sidebar subtitles report real state only.
function renderNav() {
  const missing = missingList();
  $('nav-sign-state').textContent = state.running
    ? `Signing ${state.percent || 0}%`
    : state.signed ? 'Signed' : missing.length ? `Needs ${missing.length} ${missing.length === 1 ? 'item' : 'items'}` : 'Ready';
  $('nav-install-state').textContent = state.installPath ? (installReady() ? 'Ready' : 'Choose a target') : 'No file chosen';
  $('nav-activity-state').textContent = state.errors ? `${state.errors} ${state.errors === 1 ? 'error' : 'errors'}` : '';
}

function updateInstall() {
  const ready = installReady();
  $('install').disabled = state.running || !ready;
  $('install-hint').textContent = !state.installPath ? 'Choose a signed .ipa.' : $('target').disabled ? 'No target available.' : ready ? 'Ready to install.' : 'Choose a target.';
  renderNav();
}

// ---------- Input handling ----------
async function loadIpa(path) {
  if (!path) return;
  state.ipaPath = path;
  state.ipa = null;
  $('ipa-path').value = path;
  $('ipa-status').className = 'status';
  $('ipa-status').textContent = 'Reading the archive…';
  renderIpa();
  const res = await signer.inspectIpa({ ipaPath: path });
  if (!res.ok) {
    $('ipa-status').className = 'status err';
    $('ipa-status').textContent = `${res.error.title}. ${res.error.hint}`;
    state.ipaPath = '';
    updateStart();
    return;
  }
  state.ipa = res.data;
  $('ipa-status').textContent = '';
  const base = path.replace(/\.ipa$/i, '');
  state.outputPath = `${base}-signed.ipa`;
  $('output-path').value = state.outputPath;
  if (res.data.platform === 'IOSSIMULATOR') $('ipa-status').textContent = 'Simulator build: it can run on simulators only.';
  renderIpa();
  renderProfiles();
  updateStart();
}

async function loadAssets() {
  $('identity').disabled = true;
  $('profile').disabled = true;
  const [ids, profs] = await Promise.all([signer.listIdentities(), signer.listProfiles()]);
  state.identities = ids.ok ? ids.data : [];
  if (!ids.ok) logLocal('error', `Certificates: ${ids.error.title}`);
  state.profiles = profs.ok ? profs.data.profiles : [];
  state.unreadable = profs.ok ? profs.data.unreadable : [];
  if (!profs.ok) logLocal('error', `Profiles: ${profs.error.title}`);
  renderIdentities();
  renderProfiles();
  updateStart();
}

async function importProfile() {
  const res = await signer.importProfile();
  if (!res.ok) {
    showError($('result'), res.error);
    return false;
  }
  if (res.data.canceled) return false;
  await loadAssets();
  $('profile').value = res.data.profile.uuid;
  renderProfileNote();
  updateStart();
  return true;
}

// ---------- Install ----------
function installReady() {
  return Boolean(state.installPath) && Boolean($('target').value) && !$('target').disabled;
}

// Shows what the chosen file is, so a wrong pick is obvious before installing.
async function setInstallFile(path) {
  state.installPath = '';
  $('install-path').value = path;
  $('checks').replaceChildren();
  $('checks-card').hidden = true;
  $('install-note').textContent = 'Reading the archive…';
  updateInstall();
  const res = await signer.inspectIpa({ ipaPath: path });
  if (!res.ok) {
    $('install-note').textContent = `${res.error.title}. ${res.error.hint}`;
    return;
  }
  state.installPath = path;
  const i = res.data;
  const built = { IOSSIMULATOR: 'simulator build', IOS: 'device build', MACOS: 'macOS binary' }[i.platform] || 'unknown platform';
  $('install-note').textContent = `${i.name || i.bundleId} ${i.version}, ${i.bundleId}, ${built}, ${i.hasEmbeddedProfile ? 'signed with an embedded profile' : 'no embedded profile'}.`;
  updateInstall();
}

function renderTargets() {
  const sel = $('target');
  const { simulators, devices, errors } = state.targets;
  sel.replaceChildren();
  if (!simulators.length && !devices.length) {
    sel.append(el('option', { value: '', text: 'No targets found' }));
    sel.disabled = true;
  } else {
    sel.disabled = false;
    if (devices.length) {
      const g = el('optgroup', { label: 'Devices' });
      devices.forEach((d) => g.append(el('option', { value: d.id, text: `${d.label}${d.connected ? '' : ' (not connected)'}` })));
      sel.append(g);
    }
    if (simulators.length) {
      const g = el('optgroup', { label: 'Simulators' });
      simulators.forEach((s) => g.append(el('option', { value: s.id, text: `${s.label}${s.state === 'Booted' ? ' (running)' : ''}` })));
      sel.append(g);
    }
  }
  $('target-note').textContent = errors.length ? errors.join(' ') : (!simulators.length && !devices.length ? 'No simulators or connected devices. Connect an iPhone and tap Refresh.' : '');
  updateInstall();
}

async function refreshTargets() {
  $('target-note').textContent = 'Looking for simulators and devices…';
  const res = await signer.listTargets();
  state.targets = res.ok ? res.data : { simulators: [], devices: [], errors: [res.error.title] };
  renderTargets();
}

function renderChecks(checks) {
  const ul = $('checks');
  ul.replaceChildren();
  $('checks-card').hidden = false;
  checks.forEach((c) => {
    ul.append(el('li', { class: c.status }, el('span', { class: 'tag', text: c.status.toUpperCase() }), el('span', {}, document.createTextNode(c.label), ...(c.detail ? [el('span', { class: 'detail', text: c.detail })] : []))));
  });
}

async function runInstall() {
  $('install').disabled = true;
  $('checks').replaceChildren();
  $('checks-card').hidden = true;
  $('target-note').textContent = 'Installing…';
  const res = await signer.install({ targetId: $('target').value, ipaPath: state.installPath });
  if (res.ok) {
    renderChecks([...res.data.pre.checks, { label: 'App present on target', status: res.data.post.ok ? 'pass' : 'fail', detail: res.data.post.detail }]);
    $('target-note').textContent = 'Installed.';
  } else {
    $('target-note').textContent = 'Install blocked.';
    renderChecks([{ label: res.error.title, status: 'fail', detail: res.error.hint || res.error.detail }]);
  }
  updateInstall();
}

// ---------- Sign ----------
async function startSign() {
  const id = currentIdentity();
  const profile = currentProfile();
  setRunning(true);
  state.signed = null;
  $('result').replaceChildren();
  renderSteps();
  onProgress({ stepIndex: 0, status: 'running', percent: 0, message: 'Starting' });
  const res = await signer.startSign({
    ipaPath: state.ipaPath,
    outputPath: state.outputPath,
    identitySha1: id.sha1,
    profileUuid: profile.uuid,
    newBundleId: $('bundle-id').value.trim(),
    displayName: $('display-name').value.trim(),
    removeExtensions: $('remove-ext').checked,
  });
  if (res.ok) {
    state.signed = res.data;
    showSuccess(res.data);
    setRunning(false);
    await setInstallFile(res.data.outputPath);
    await refreshTargets();
    return;
  }
  if (res.error.code === 'CANCELLED') {
    $('result').replaceChildren(el('p', { class: 'result-title', text: 'Cancelled. No output file was written.' }));
  } else {
    showError($('result'), res.error);
  }
  setRunning(false);
}

// ---------- Delete ----------
// Confirmation happens in the main process, so a compromised page cannot skip it.
async function deleteSelectedProfile() {
  const p = currentProfile();
  if (!p) return;
  const res = await signer.deleteProfile({ uuid: p.uuid });
  if (!res.ok) { showError($('result'), res.error); return; }
  if (res.data.canceled) return;
  await loadAssets();
  $('result').replaceChildren(
    el('p', { class: 'result-title ok', text: `Moved "${p.name}" to the Trash` }),
    el('p', { class: 'result-hint', text: 'It is still valid at Apple. Open the profile guide to create or re-download one.' }),
  );
}

async function deleteSelectedIdentity() {
  const i = currentIdentity();
  if (!i) return;
  const res = await signer.deleteIdentity({ sha1: i.sha1 });
  if (!res.ok) { showError($('result'), res.error); return; }
  if (res.data.canceled) return;
  await loadAssets();
  $('result').replaceChildren(
    el('p', { class: 'result-title ok', text: `Deleted "${i.name}" from the keychain` }),
    el('p', { class: 'result-hint', text: 'Create a new certificate from the Certificate card. To revoke the old one at Apple, use Xcode, Settings, Accounts, Manage Certificates.' }),
  );
}

// ---------- Placeholder app: Xcode creates the certificate and profile ----------
const dummyState = { teams: [], running: false };

function renderDummyTeam() {
  const team = dummyState.teams.find((t) => t.teamId === selected('dummy-team'));
  if (team) {
    $('dummy-bundle').value = team.suggestedBundleId;
    $('dummy-team-note').textContent = team.free
      ? 'Free Apple ID: the profile lasts 7 days, and it can register 10 new App IDs a week.'
      : 'Paid team: the profile lasts a year.';
  } else {
    $('dummy-team-note').textContent = '';
  }
  updateDummyAction();
}

// One button, three honest labels: create, reuse what exists, or replace it.
function updateDummyAction() {
  const team = selected('dummy-team');
  const bundle = $('dummy-bundle').value.trim();
  const exists = state.profiles.some((p) => !p.expired && p.bundlePattern === bundle && p.teamId === team);
  $('dummy-replace-row').hidden = !exists;
  if (!exists) $('dummy-replace').checked = false;
  $('dummy-create').textContent = !exists ? 'Create with Xcode' : $('dummy-replace').checked ? 'Recreate with Xcode' : 'Use existing profile';
  $('dummy-create').disabled = dummyState.running || !team || !bundle;
}

async function loadDummyForm() {
  $('dummy-create').disabled = true;
  $('dummy-status').textContent = '';
  const res = await signer.listTeams();
  const data = res.ok ? res.data : { teams: [], devices: [] };
  dummyState.teams = data.teams;
  const has = data.teams.length > 0;
  $('quick-empty').hidden = has;
  $('quick-form').hidden = !has;
  setOptions($('dummy-team'), data.teams.map((t) => ({ value: t.teamId, label: `${t.name} (${t.teamId})${t.free ? ', free' : ''}` })), { placeholder: 'No teams found' });
  const dev = $('dummy-device');
  dev.replaceChildren(el('option', { value: '', text: 'None, create without a device' }));
  data.devices.forEach((d) => dev.append(el('option', { value: d.udid, text: d.label })));
  renderDummyTeam();
}

function openGuide() {
  $('guide').showModal();
  loadDummyForm();
}

function setDummyBar(percent) {
  const bar = $('dummy-bar');
  bar.hidden = percent === null;
  if (percent !== null) {
    bar.setAttribute('aria-valuenow', String(percent));
    $('dummy-bar-fill').style.width = `${percent}%`;
  }
}

async function createDummy() {
  dummyState.running = true;
  for (const id of ['dummy-team', 'dummy-device', 'dummy-bundle', 'dummy-replace', 'dummy-reload']) $(id).disabled = true;
  $('dummy-create').disabled = true;
  $('dummy-create').textContent = 'Working…';
  setDummyBar(0);
  $('dummy-status').textContent = 'Starting…';
  const replace = !$('dummy-replace-row').hidden && $('dummy-replace').checked;
  const res = await signer.createDummy({ teamId: selected('dummy-team'), bundleId: $('dummy-bundle').value.trim(), deviceUdid: selected('dummy-device'), replace });
  dummyState.running = false;
  for (const id of ['dummy-team', 'dummy-device', 'dummy-bundle', 'dummy-replace', 'dummy-reload']) $(id).disabled = false;
  setDummyBar(null);
  updateDummyAction();
  if (!res.ok) {
    $('dummy-status').textContent = res.error.code === 'CANCELLED' ? 'Cancelled.' : `${res.error.title}. ${res.error.hint}`;
    return;
  }
  const d = res.data;
  await loadAssets();
  $('identity').value = d.identitySha1;
  renderIdentityNote();
  $('bundle-id').value = d.bundleId;
  renderProfiles();
  $('profile').value = d.profileUuid;
  const hasExt = state.ipa && (state.ipa.extensions.length > 0 || state.ipa.hasWatch);
  if (hasExt) $('remove-ext').checked = true;
  renderProfileNote();
  updateStart();
  $('guide').close();
  showView('sign');
  $('result').replaceChildren(
    el('p', { class: 'result-title ok', text: `Placeholder ready: ${d.bundleId}${d.reused ? ' (reused)' : ''}` }),
    el('p', { class: 'result-hint', text: `The certificate and profile are selected, and the new bundle ID is filled in. The profile expires ${fmtDate(d.expiresAt)}.${hasExt ? ' App extensions will be removed, because this profile only covers the placeholder ID.' : ''}` }),
  );
}

// ---------- Wiring ----------
function bind() {
  $('choose-ipa').addEventListener('click', async () => {
    const r = await signer.chooseIpa();
    if (r.ok && r.data.path) loadIpa(r.data.path);
  });
  $('choose-output').addEventListener('click', async () => {
    const r = await signer.chooseOutput({ suggested: state.outputPath || 'signed.ipa' });
    if (r.ok && r.data.path) { state.outputPath = r.data.path; $('output-path').value = r.data.path; updateStart(); }
  });
  $('identity').addEventListener('change', () => { renderIdentityNote(); renderProfiles(); updateStart(); });
  $('profile').addEventListener('change', () => { renderProfileNote(); updateStart(); });
  $('bundle-id').addEventListener('input', () => {
    const v = $('bundle-id').value.trim();
    $('bundle-note').textContent = v && !/^[A-Za-z0-9.-]+$/.test(v) ? 'Use letters, digits, dots and hyphens only.' : 'Leave empty to keep the app\'s own ID.';
    renderProfiles();
    updateStart();
  });
  $('import-profile').addEventListener('click', importProfile);
  $('rescan').addEventListener('click', loadAssets);
  $('open-guide').addEventListener('click', openGuide);
  $('open-guide-cert').addEventListener('click', openGuide);
  $('dummy-team').addEventListener('change', renderDummyTeam);
  $('dummy-create').addEventListener('click', createDummy);
  $('dummy-reload').addEventListener('click', loadDummyForm);
  $('dummy-bundle').addEventListener('input', updateDummyAction);
  $('dummy-replace').addEventListener('change', updateDummyAction);
  $('delete-profile').addEventListener('click', deleteSelectedProfile);
  $('delete-identity').addEventListener('click', deleteSelectedIdentity);
  signer.onDummyProgress((p) => {
    if (!dummyState.running) return;
    setDummyBar(p.percent);
    $('dummy-status').textContent = `${p.step}: ${p.message}`;
  });
  // Closing the dialog while Xcode is working stops the run.
  $('guide').addEventListener('close', () => { if (dummyState.running) signer.cancelSign(); });
  $('guide-import').addEventListener('click', async () => { if (await importProfile()) $('guide').close(); });
  $('guide-reveal').addEventListener('click', () => signer.revealProfiles());
  document.querySelectorAll('[data-link]').forEach((b) => b.addEventListener('click', () => signer.openLink({ url: b.dataset.link })));
  $('start').addEventListener('click', startSign);
  $('cancel').addEventListener('click', () => signer.cancelSign());
  $('refresh-targets').addEventListener('click', refreshTargets);
  $('target').addEventListener('change', updateInstall);
  document.querySelectorAll('.nav-item').forEach((b) => b.addEventListener('click', () => showView(b.dataset.view)));
  signer.onMenuView(showView);
  initAcquire();
  initExplore();
  initAnalyze();
  $('install').addEventListener('click', runInstall);
  $('choose-install').addEventListener('click', async () => {
    const r = await signer.chooseIpa();
    if (r.ok && r.data.path) setInstallFile(r.data.path);
  });
  $('save-log').addEventListener('click', () => signer.saveLog());
  $('clear-log').addEventListener('click', clearActivityLog);
  $('copy-log').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('log').innerText);
      $('copy-log').textContent = 'Copied';
    } catch {
      $('copy-log').textContent = 'Copy failed';
    }
    setTimeout(() => { $('copy-log').textContent = 'Copy'; }, 1500);
  });

  let theme = 'system';
  try { theme = localStorage.getItem('theme') || 'system'; } catch { /* storage unavailable */ }
  $('theme').value = theme;
  signer.setTheme({ mode: theme });
  $('theme').addEventListener('change', () => {
    try { localStorage.setItem('theme', $('theme').value); } catch { /* storage unavailable */ }
    signer.setTheme({ mode: $('theme').value });
  });

  const zone = $('drop-zone');
  window.addEventListener('dragover', (e) => { e.preventDefault(); zone.classList.add('drag'); });
  window.addEventListener('dragleave', (e) => { if (e.target === document.documentElement || !e.relatedTarget) zone.classList.remove('drag'); });
  // A dropped .ipa goes to whichever view is showing; Acquire takes several
  // at once as a decrypt queue, the others take the first one.
  window.addEventListener('drop', (e) => {
    e.preventDefault();
    zone.classList.remove('drag');
    const all = [...e.dataTransfer.files].map((f) => signer.pathForFile(f)).filter(Boolean);
    const paths = all.filter((p) => p.toLowerCase().endsWith('.ipa'));
    if (!paths.length) {
      // Sign's own check explains why a non-.ipa file was refused.
      if (all.length && state.view === 'sign' && !state.running) loadIpa(all[0]);
      return;
    }
    if (state.view === 'acquire') { if (!acq.decrypting && !acq.verifying) acqSetFiles(paths); return; }
    if (state.view === 'explore') { exploreOpenIpa(paths[0]); return; }
    if (state.view === 'analyze') { analyzeLoadIpa(paths[0]); return; }
    if (!state.running) { loadIpa(paths[0]); if (state.view !== 'sign') showView('sign'); }
  });

  signer.onProgress(onProgress);
  signer.onLog(appendLog);
  signer.onMenuOpenIpa(() => $('choose-ipa').click());
  signer.onMenuImportProfile(importProfile);
}

async function init() {
  bind();
  const history = await signer.getLog();
  if (history.ok) history.data.entries.forEach(appendLog);

  const env = await signer.checkEnv();
  state.env = env.ok ? env.data : { supported: false, reason: env.error.title, steps: [], tools: [] };
  state.steps = state.env.steps || [];
  renderSteps();
  const line = $('env-line');
  if (state.env.supported) {
    line.textContent = state.env.xcode.version || 'Xcode tools ready';
    line.title = state.env.xcode.path;
  } else {
    line.textContent = 'Signing is unavailable on this machine.';
    const banner = $('env-banner');
    banner.hidden = false;
    banner.replaceChildren(el('strong', { text: 'Not ready. ' }), document.createTextNode(state.env.reason));
  }
  if (state.env.supported) {
    await loadAssets();
    refreshTargets();
  } else {
    setOptions($('identity'), [], { placeholder: 'Unavailable' });
    setOptions($('profile'), [], { placeholder: 'Unavailable' });
  }
  renderTargets();
  updateStart();
  let saved = 'sign';
  try { saved = localStorage.getItem('view') || 'sign'; } catch { /* storage unavailable */ }
  showView(saved);
}

// ---------- Acquire (App Store) ----------
const acq = { signedIn: false, running: false, apps: [], loaded: false, file: '', devices: [], decrypting: false, engine: 'frida', unfairplay: null, unfairplayPath: null, installedApps: [], models: [], settingUp: false, verifying: false, files: [], cancelRequested: false, batchLabel: '' };

function engine() {
  return $('acq-engine-unfairplay').checked ? 'unfairplay' : 'frida';
}

function renderDecrypt() {
  $('acq-file').value = acq.files.length > 1
    ? `${acq.files.length} files: ${acq.files.map(baseName).join(', ')}`
    : acq.file;
  const isFrida = engine() === 'frida';
  $('acq-frida-engine').hidden = !isFrida;
  $('acq-unfairplay-engine').hidden = isFrida;
  const sel = $('acq-target');
  sel.disabled = acq.decrypting || acq.devices.length === 0;
  const ready = isFrida ? Boolean(sel.value) && !sel.disabled : unfairplayReady();
  const busy = acq.decrypting || acq.verifying;
  $('acq-decrypt').disabled = busy || !acq.file || !ready;
  setButtonLabel($('acq-decrypt'), acq.decrypting ? 'Decrypting…' : 'Decrypt');
  $('acq-verify').hidden = isFrida;
  $('acq-verify').disabled = busy || acq.files.length !== 1 || !ready;
  $('acq-cancel').hidden = !(acq.running || busy);
  setButtonLabel($('acq-verify'), acq.verifying ? 'Checking…' : 'Check only (dry run)');

  if (!isFrida) {
    const appsSel = $('acq-unfairplay-apps');
    appsSel.disabled = acq.settingUp || acq.installedApps.length === 0;
    $('acq-unfairplay-setup').disabled = acq.settingUp || !appsSel.value;
    setButtonLabel($('acq-unfairplay-setup'), acq.settingUp ? 'Setting up…' : 'Set up with this app');
  }
}

async function acqRefreshTargets() {
  const res = await signer.listTargets();
  acq.devices = res.ok ? res.data.devices.filter((d) => d.connected && d.udid) : [];
  setOptions($('acq-target'), acq.devices.map((d) => ({ value: d.id, label: d.label })), { placeholder: 'No connected device' });
  renderDecrypt();
}

// A saved model is all decrypt needs; doctor's decrypt_ready is the same
// signal from the tool's side, so either one counts.
function unfairplayReady() {
  const u = acq.unfairplay;
  return Boolean(u && u.available && (u.enrolled || u.models.length > 0));
}

async function acqCheckUnfairplay() {
  $('acq-unfairplay-status').textContent = 'Checking…';
  await acqRefreshUnfairplayPath();
  const res = await signer.unfairplayStatus();
  acq.unfairplay = res.ok ? res.data : { available: false, enrolled: false, models: [], selectedModel: '' };
  const u = acq.unfairplay;
  const ready = unfairplayReady();
  if (!u.available) {
    const where = acq.unfairplayPath ? acq.unfairplayPath.resolved : 'unfairplay';
    $('acq-unfairplay-status').textContent = `unfairplay is not installed, or not found at "${where}". Build it from github.com/DrWhax/unfairplay, or set its exact path under "Unfairplay location" below.`;
  } else if (!ready) {
    $('acq-unfairplay-status').textContent = 'Installed, but no model saved yet. Run setup below once; after that, decrypting needs no password.';
  } else {
    const n = u.models.length;
    $('acq-unfairplay-status').textContent = `Ready${n ? `: ${n} saved model${n === 1 ? '' : 's'}` : ''}. Choose a file and decrypt; no password needed.`;
  }
  acqRenderModels(u.models, u.selectedModel);
  $('acq-unfairplay-setup-details').open = u.available && !ready;
  if (!u.available) $('acq-unfairplay-path-details').open = true;
  renderDecrypt();
}

async function acqRefreshInstalledApps() {
  const sel = $('acq-unfairplay-apps');
  const res = await signer.unfairplayListInstalledApps();
  acq.installedApps = res.ok ? res.data : [];
  setOptions(sel, acq.installedApps.map((a) => ({ value: a.appPath, label: `${a.name}${a.bundleId ? ` (${a.bundleId})` : ''}` })), { placeholder: 'No "iPhone & iPad App on Mac" found in /Applications' });
  await acqUpdateUnfairplayCommand();
  renderDecrypt();
}

async function acqUpdateUnfairplayCommand() {
  const appPath = selected('acq-unfairplay-apps');
  const cmd = await signer.unfairplaySetupCommand({ appPath: appPath || undefined });
  $('acq-unfairplay-command').value = cmd.ok ? cmd.data.command : '';
}

function acqRenderModels(models, selectedModel) {
  const sel = $('acq-unfairplay-models');
  acq.models = models;
  $('acq-unfairplay-model-field').hidden = models.length === 0;
  // A model is always optional (unfairplay picks the newest saved one when
  // none is passed), so the "use newest" row is a real option, not setOptions'
  // disabled "none available" placeholder.
  setOptions(sel, [
    { value: '', label: 'Use the newest saved model' },
    ...models.map((m) => ({ value: m.path, label: `${m.selector} · ${(m.size / 1024).toFixed(1)} KB · ${new Date(m.mtime).toLocaleString()}` })),
  ]);
  sel.value = selectedModel || '';
}

async function acqRefreshUnfairplayPath() {
  const res = await signer.unfairplayGetPath();
  if (!res.ok) return;
  acq.unfairplayPath = res.data;
  $('acq-unfairplay-path-default').textContent = res.data.default;
  const input = $('acq-unfairplay-path-input');
  if (document.activeElement !== input) input.value = res.data.configured || '';
}

async function acqSaveUnfairplayPath() {
  const value = $('acq-unfairplay-path-input').value.trim();
  const res = await signer.unfairplaySetPath({ unfairplayPath: value || null });
  if (!res.ok) {
    $('acq-unfairplay-path-note').textContent = `${res.error.title}. ${res.error.hint}`;
    return;
  }
  acq.unfairplayPath = res.data;
  $('acq-unfairplay-path-note').textContent = `Now using: ${res.data.resolved}`;
  await acqCheckUnfairplay();
}

async function acqResetUnfairplayPath() {
  $('acq-unfairplay-path-input').value = '';
  await acqSaveUnfairplayPath();
}

async function acquireSetupUnfairplay() {
  const appPath = selected('acq-unfairplay-apps');
  if (!appPath) return;
  acq.settingUp = true;
  renderDecrypt();
  $('acq-unfairplay-setup-note').textContent = 'Asking macOS for your password…';
  const res = await signer.unfairplaySetup({ appPath });
  acq.settingUp = false;
  if (!res.ok) {
    $('acq-unfairplay-setup-note').textContent = res.error.code === 'CANCELLED' ? 'Cancelled.' : `${res.error.title}. ${res.error.hint}`;
    renderDecrypt();
    return;
  }
  $('acq-unfairplay-setup-note').textContent = `Model saved${res.data.modelReused ? ' (reused existing model)' : ''}, plaintext_verified=${res.data.plaintextVerified}.`;
  await acqCheckUnfairplay();
}

const baseName = (p) => p.split('/').pop();

function acqSetFiles(paths) {
  acq.files = paths.filter((p) => p.toLowerCase().endsWith('.ipa'));
  acq.file = acq.files[0] || '';
  $('acq-result').replaceChildren();
  renderDecrypt();
}

// Every place a decrypted file can go next, so the result is one click from
// signing, browsing or static analysis.
function acqHandoffButtons(outputPath, { primary = true } = {}) {
  const sign = el('button', { type: 'button', class: primary ? 'primary' : '', text: 'Sign this…' });
  sign.addEventListener('click', () => { loadIpa(outputPath); showView('sign'); });
  const explore = el('button', { type: 'button', text: 'Explore…' });
  explore.addEventListener('click', () => { exploreOpenIpa(outputPath); showView('explore'); });
  const analyze = el('button', { type: 'button', text: 'Analyze…' });
  analyze.addEventListener('click', () => { analyzeLoadIpa(outputPath); showView('analyze'); });
  const reveal = el('button', { type: 'button', text: 'Show in Finder' });
  reveal.addEventListener('click', () => signer.reveal({ target: outputPath }));
  return el('div', { class: 'row' }, sign, explore, analyze, reveal);
}

function acqDecryptTitle(d) {
  if (d.alreadyDecrypted) return 'Already decrypted: no FairPlay-encrypted binaries, nothing to do';
  if (d.engine === 'unfairplay') return `Decrypted ${d.encryptedImages != null ? `${d.encryptedImages} image${d.encryptedImages === 1 ? '' : 's'}` : ''}`.trim();
  return `Decrypted ${d.patched.length} binar${d.patched.length === 1 ? 'y' : 'ies'}`;
}

function acqDecryptWarnings(d) {
  const out = [];
  if (d.engine === 'unfairplay' && d.plaintextVerified === false) {
    out.push(el('p', { class: 'warn-line', text: 'plaintext_verified is false: this image had no pre-encryption hash to check against, so the decrypted bytes are not independently confirmed.' }));
  }
  if (d.missing && d.missing.length) {
    const why = d.engine === 'unfairplay'
      ? 'unfairplay reported success, but these binaries still have cryptid set.'
      : 'Never loaded by the app. Extensions are removed when signing with the placeholder profile.';
    out.push(el('p', { class: 'warn-line', text: `Still encrypted: ${d.missing.join(', ')}. ${why}` }));
  }
  return out;
}

async function acqDecryptOne(ipaPath) {
  return engine() === 'unfairplay'
    ? signer.unfairplayDecrypt({ ipaPath, modelPath: selected('acq-unfairplay-models') || undefined })
    : signer.decrypt({ targetId: $('acq-target').value, ipaPath });
}

// Files run one after another (each call is its own exclusive operation);
// Cancel aborts the running one and skips the rest.
async function acquireDecrypt() {
  const files = acq.files.slice();
  acq.decrypting = true;
  acq.cancelRequested = false;
  $('acq-result').replaceChildren();
  renderDecrypt();
  const results = [];
  for (let i = 0; i < files.length; i += 1) {
    if (acq.cancelRequested) break;
    acq.batchLabel = files.length > 1 ? `[${i + 1}/${files.length}] ${baseName(files[i])}: ` : '';
    $('acq-decrypt-note').textContent = `${acq.batchLabel}Starting…`;
    const res = await acqDecryptOne(files[i]);
    results.push({ path: files[i], res });
    if (!res.ok && res.error.code === 'CANCELLED') break;
  }
  acq.decrypting = false;
  acq.batchLabel = '';
  renderDecrypt();
  const cancelled = acq.cancelRequested || results.some((r) => !r.res.ok && r.res.error.code === 'CANCELLED');
  $('acq-decrypt-note').textContent = cancelled ? 'Cancelled.' : '';

  if (files.length === 1) {
    const { res } = results[0] || {};
    if (!res || (!res.ok && res.error.code === 'CANCELLED')) return;
    if (!res.ok) { showError($('acq-result'), res.error); return; }
    const d = res.data;
    $('acq-result').replaceChildren(
      el('p', { class: 'result-title ok', text: acqDecryptTitle(d) }),
      el('p', { class: 'result-path', text: d.outputPath }),
      ...acqDecryptWarnings(d),
      acqHandoffButtons(d.outputPath),
    );
    return;
  }

  const ok = results.filter((r) => r.res.ok).length;
  const skipped = files.length - results.length;
  const rows = results.map(({ path, res }) => {
    if (!res.ok) {
      return el('li', { class: 'batch-item' },
        el('p', { class: 'result-title bad', text: `${baseName(path)}: ${res.error.code === 'CANCELLED' ? 'Cancelled' : res.error.title}` }),
        ...(res.error.hint && res.error.code !== 'CANCELLED' ? [el('p', { class: 'note', text: res.error.hint })] : []));
    }
    const d = res.data;
    return el('li', { class: 'batch-item' },
      el('p', { class: 'result-title ok', text: `${baseName(path)}: ${acqDecryptTitle(d)}` }),
      el('p', { class: 'result-path', text: d.outputPath }),
      ...acqDecryptWarnings(d),
      acqHandoffButtons(d.outputPath, { primary: false }));
  });
  $('acq-result').replaceChildren(
    el('p', { class: `result-title ${ok === files.length ? 'ok' : 'bad'}`, text: `${ok} of ${files.length} decrypted${skipped ? `, ${skipped} skipped` : ''}` }),
    el('ul', { class: 'batch-list' }, ...rows),
  );
}

async function acquireVerify() {
  acq.verifying = true;
  renderDecrypt();
  $('acq-decrypt-note').textContent = 'Checking with a dry run (nothing is written)…';
  const res = await signer.unfairplayVerify({ ipaPath: acq.file, modelPath: selected('acq-unfairplay-models') || undefined });
  acq.verifying = false;
  renderDecrypt();
  $('acq-decrypt-note').textContent = '';
  if (!res.ok) {
    if (res.error.code === 'CANCELLED') { $('acq-decrypt-note').textContent = 'Cancelled.'; return; }
    showError($('acq-result'), res.error);
    return;
  }
  $('acq-result').replaceChildren(
    el('p', { class: 'result-title ok', text: 'Decryptable with this model' }),
    el('p', { class: 'note', text: 'Dry run only: no file was written. Click Decrypt to produce the .ipa.' }),
  );
}

const acqSelected = () => acq.apps.find((a) => String(a.trackId) === $('acq-results').value);

function acqAccountLine(d) {
  return `${d.name || d.email} (${d.email}), store ${d.storefront || 'unknown'}`;
}

function renderAcquire() {
  const app = acqSelected();
  $('acq-signed-out').hidden = acq.signedIn;
  $('acq-signed-in').hidden = !acq.signedIn;
  $('acq-search-card').disabled = !acq.signedIn || acq.running;
  $('acq-download').disabled = !acq.signedIn || acq.running || !app;
  setButtonLabel($('acq-download'), acq.running ? 'Downloading…' : 'Download');
  $('acq-cancel').hidden = !(acq.running || acq.decrypting || acq.verifying);
  $('acq-hint').textContent = !acq.signedIn ? 'Sign in to search.' : !app ? 'Search and choose an app.' : `Ready: ${app.bundleId}`;
  $('nav-acquire-state').textContent = acq.signedIn ? 'Signed in' : 'Signed out';
}

async function loadAcquire() {
  if (acq.loaded) return;
  acq.loaded = true;
  const res = await signer.storeStatus();
  if (!res.ok) {
    acq.loaded = false;
    $('acq-login-note').textContent = `${res.error.title}. ${res.error.hint}`;
    return;
  }
  acq.signedIn = res.data.signedIn;
  if (acq.signedIn) $('acq-account').textContent = acqAccountLine(res.data);
  renderAcquire();
}

async function acquireLogin() {
  $('acq-login').disabled = true;
  $('acq-login-note').textContent = 'Signing in…';
  const res = await signer.storeLogin({ email: $('acq-email').value, password: $('acq-password').value, code: $('acq-code').value });
  $('acq-login').disabled = false;
  if (!res.ok) {
    if (res.error.code === 'AUTH_CODE_REQUIRED') {
      $('acq-code-row').hidden = false;
      $('acq-code').focus();
    }
    $('acq-login-note').textContent = `${res.error.title}. ${res.error.hint}`;
    return;
  }
  // The password leaves the page as soon as the session is sealed.
  $('acq-password').value = '';
  $('acq-code').value = '';
  $('acq-code-row').hidden = true;
  $('acq-login-note').textContent = '';
  acq.signedIn = true;
  $('acq-account').textContent = acqAccountLine(res.data);
  renderAcquire();
}

async function acquireLogout() {
  const res = await signer.storeLogout();
  if (!res.ok) {
    $('acq-login-note').textContent = `${res.error.title}. ${res.error.hint}`;
    return;
  }
  acq.signedIn = false;
  acq.apps = [];
  $('acq-results').replaceChildren();
  $('acq-results').hidden = true;
  $('acq-result').replaceChildren();
  $('acq-login-note').textContent = 'Session deleted.';
  renderAcquire();
}

async function acquireSearch() {
  $('acq-search-note').textContent = 'Searching…';
  const res = await signer.storeSearch({ term: $('acq-term').value });
  if (!res.ok) {
    $('acq-search-note').textContent = `${res.error.title}. ${res.error.hint}`;
    return;
  }
  acq.apps = res.data || [];
  const list = $('acq-results');
  list.replaceChildren(...acq.apps.map((a) => el('option', { value: String(a.trackId), text: `${a.trackName} ${a.version || ''} · ${a.bundleId} · ${a.price ? `$${a.price}` : 'free'}` })));
  list.hidden = acq.apps.length === 0;
  $('acq-search-note').textContent = acq.apps.length ? `${acq.apps.length} found. Only free apps can be downloaded.` : 'No results.';
  renderAcquire();
}

async function acquireDownload() {
  const app = acqSelected();
  if (!app) return;
  acq.running = true;
  $('acq-result').replaceChildren(el('p', { class: 'result-hint', text: 'Downloading… 0%' }));
  renderAcquire();
  const res = await signer.storeDownload({ bundleId: app.bundleId });
  acq.running = false;
  renderAcquire();
  if (!res.ok) {
    if (res.error.code === 'CANCELLED') $('acq-result').replaceChildren(el('p', { class: 'result-hint', text: 'Cancelled.' }));
    else showError($('acq-result'), res.error);
    return;
  }
  acqSetFiles([res.data.path]);
  renderDecrypt();
  const reveal = el('button', { type: 'button', text: 'Show in Finder' });
  reveal.addEventListener('click', () => signer.reveal({ target: res.data.path }));
  $('acq-result').replaceChildren(
    el('p', { class: 'result-title ok', text: `Downloaded ${res.data.name} ${res.data.version}` }),
    el('p', { class: 'result-path', text: res.data.path }),
    el('p', { class: 'warn-line', text: 'This file is FairPlay-encrypted. Decrypt it on a jailbroken target before signing.' }),
    el('div', { class: 'row' }, reveal),
  );
}

function initAcquire() {
  $('acq-login').addEventListener('click', acquireLogin);
  $('acq-logout').addEventListener('click', acquireLogout);
  $('acq-search').addEventListener('click', acquireSearch);
  $('acq-term').addEventListener('keydown', (e) => { if (e.key === 'Enter') acquireSearch(); });
  $('acq-results').addEventListener('change', renderAcquire);
  $('acq-download').addEventListener('click', acquireDownload);
  $('acq-cancel').addEventListener('click', () => { if (acq.decrypting) acq.cancelRequested = true; signer.cancelSign(); });
  $('acq-choose').addEventListener('click', async () => {
    const r = await signer.chooseIpa({ multiple: true });
    if (r.ok && r.data.paths) acqSetFiles(r.data.paths);
  });
  $('acq-refresh').addEventListener('click', acqRefreshTargets);
  $('acq-target').addEventListener('change', renderDecrypt);
  document.querySelectorAll('input[name="acq-engine"]').forEach((r) => r.addEventListener('change', () => {
    renderDecrypt();
    if (engine() === 'unfairplay' && !acq.unfairplay) acqCheckUnfairplay();
  }));
  $('acq-unfairplay-copy').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText($('acq-unfairplay-command').value); } catch { /* clipboard unavailable */ }
  });
  $('acq-unfairplay-recheck').addEventListener('click', acqCheckUnfairplay);
  $('acq-unfairplay-open-store').addEventListener('click', async () => {
    const res = await signer.unfairplayOpenAppStore();
    if (!res.ok) $('acq-unfairplay-setup-note').textContent = `${res.error.title}. ${res.error.hint}`;
  });
  $('acq-unfairplay-refresh-apps').addEventListener('click', acqRefreshInstalledApps);
  $('acq-unfairplay-apps').addEventListener('change', () => { acqUpdateUnfairplayCommand(); renderDecrypt(); });
  $('acq-unfairplay-setup').addEventListener('click', acquireSetupUnfairplay);
  $('acq-unfairplay-path-save').addEventListener('click', acqSaveUnfairplayPath);
  $('acq-unfairplay-path-reset').addEventListener('click', acqResetUnfairplayPath);
  $('acq-decrypt').addEventListener('click', acquireDecrypt);
  $('acq-verify').addEventListener('click', acquireVerify);
  $('acq-unfairplay-setup-details').addEventListener('toggle', () => {
    if ($('acq-unfairplay-setup-details').open && acq.unfairplay && acq.unfairplay.available) acqRefreshInstalledApps();
  });
  signer.onDecryptProgress((p) => { $('acq-decrypt-note').textContent = `${acq.batchLabel}${p.step}: ${p.message}`; });
  signer.onStoreProgress((p) => {
    if (acq.running) $('acq-result').replaceChildren(el('p', { class: 'result-hint', text: `Downloading… ${Math.round(p.percent || 0)}%` }));
  });
  renderAcquire();
}

// ---------- Explore (IPA Explorer) ----------
const explore = {
  ipaPath: '', entries: [], counts: null, selectedPath: '', selectedEntry: null,
  content: null, dirty: false, repackaging: false,
};

const dirnameOf = (p) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '');
const basenameOf = (p) => (p.includes('/') ? p.slice(p.lastIndexOf('/') + 1) : p);

function exploreDestDir() {
  if (!explore.selectedEntry) return '';
  return explore.selectedEntry.type === 'dir' ? explore.selectedEntry.path : dirnameOf(explore.selectedEntry.path);
}

function renderExploreCounts() {
  $('explore-counts').hidden = !explore.counts;
  if (!explore.counts) return;
  $('explore-count-total').textContent = explore.counts.total;
  $('explore-count-lib').textContent = explore.counts.lib;
  $('explore-count-resource').textContent = explore.counts.resource;
  $('explore-count-other').textContent = explore.counts.other;
}

function svgIcon(name) {
  const NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('class', 'icon');
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS(NS, 'use');
  use.setAttribute('href', `#${name}`);
  svg.append(use);
  return svg;
}

function renderExploreTree() {
  const ul = $('explore-tree');
  ul.replaceChildren();
  for (const entry of explore.entries) {
    const depth = Math.min(entry.path.split('/').length - 1, 8);
    const isDir = entry.type === 'dir';
    const btn = el('button', {
      type: 'button',
      class: `explore-tree-item d${depth}${isDir ? ' is-dir' : ''}`,
    },
      svgIcon(isDir ? 'icon-folder' : 'icon-file'),
      el('span', { text: basenameOf(entry.path) }));
    if (entry.path === explore.selectedPath) btn.setAttribute('aria-current', 'true');
    btn.addEventListener('click', () => selectExploreEntry(entry));
    ul.append(el('li', {}, btn));
  }
}

function renderExploreSqliteTable(table) {
  const cols = table.columns.map((c) => c.name);
  return el('div', { class: 'explore-sqlite-table' },
    el('table', {},
      el('thead', {}, el('tr', {}, ...cols.map((c) => el('th', { text: c })))),
      el('tbody', {}, ...table.rows.map((row) => el('tr', {}, ...cols.map((c) => el('td', { text: row[c] === null || row[c] === undefined ? '' : String(row[c]) })))))));
}

function renderExplorePreview() {
  const empty = $('explore-preview-empty');
  const box = $('explore-preview');
  const save = $('explore-save');
  const body = $('explore-preview-body');
  const note = $('explore-preview-note');
  note.textContent = '';

  if (!explore.selectedEntry) {
    empty.hidden = false;
    box.hidden = true;
    return;
  }
  empty.hidden = true;
  box.hidden = false;
  $('explore-preview-path').textContent = explore.selectedEntry.path;
  save.hidden = true;
  body.replaceChildren();

  if (explore.selectedEntry.type === 'dir') {
    note.textContent = 'Folder selected. "Add file…" adds into this folder.';
    return;
  }
  if (!explore.content) return;
  const c = explore.content;
  if (c.kind === 'text' || c.kind === 'json') {
    const ta = el('textarea', { spellcheck: 'false' });
    ta.value = c.text;
    ta.addEventListener('input', () => { save.hidden = false; });
    body.append(ta);
    save.hidden = false;
    save.onclick = () => exploreSaveText(ta.value);
  } else if (c.kind === 'plist') {
    note.textContent = `plist (${c.format}) - edited as JSON below`;
    const ta = el('textarea', { spellcheck: 'false' });
    ta.value = JSON.stringify(c.data, null, 2);
    ta.addEventListener('input', () => { save.hidden = false; });
    body.append(ta);
    save.hidden = false;
    save.onclick = () => exploreSaveText(ta.value);
  } else if (c.kind === 'sqlite') {
    note.textContent = c.truncated ? `Showing the first ${c.tables.length} tables` : `${c.tables.length} table(s)`;
    const wrap = el('div', { class: 'explore-sqlite' });
    for (const table of c.tables) {
      wrap.append(
        el('strong', { text: `${table.name}${table.truncated ? ' (first 50 rows)' : ''}` }),
        renderExploreSqliteTable(table),
      );
    }
    body.append(wrap);
  } else {
    note.textContent = `Binary file, ${fmtSize(c.size)}. No preview or inline edit for this type.`;
  }
}

async function selectExploreEntry(entry) {
  explore.selectedPath = entry.path;
  explore.selectedEntry = entry;
  explore.content = null;
  renderExploreTree();
  renderExplorePreview();
  if (entry.type === 'dir') return;
  const res = await signer.explorerRead({ relPath: entry.path });
  if (!res.ok) {
    $('explore-preview-note').textContent = `${res.error.title}. ${res.error.hint}`;
    return;
  }
  explore.content = res.data;
  renderExplorePreview();
}

function exploreApplyTree(tree) {
  explore.entries = tree.entries;
  explore.counts = tree.counts;
  if (explore.selectedPath && !tree.entries.some((e) => e.path === explore.selectedPath)) {
    explore.selectedPath = '';
    explore.selectedEntry = null;
    explore.content = null;
  }
  renderExploreCounts();
  renderExploreTree();
  renderExplorePreview();
  renderExploreHint();
}

function renderExploreHint() {
  $('explore-repackage').disabled = !explore.dirty || explore.repackaging;
  setButtonLabel($('explore-repackage'), explore.repackaging ? 'Repackaging…' : 'Repackage…');
  $('explore-hint').textContent = !explore.ipaPath
    ? 'Choose an .ipa to start.'
    : explore.dirty ? 'Modified - repackage to produce a new .ipa.' : 'No changes yet.';
  $('nav-explore-state').textContent = !explore.ipaPath ? '' : explore.dirty ? 'Modified' : 'Open';
}

async function exploreOpenIpa(ipaPath) {
  if (!ipaPath) return;
  explore.ipaPath = ipaPath;
  explore.dirty = false;
  explore.selectedPath = '';
  explore.selectedEntry = null;
  explore.content = null;
  $('explore-path').value = ipaPath;
  $('explore-note').textContent = 'Opening…';
  $('explore-workspace').hidden = true;
  $('explore-result').replaceChildren();
  const res = await signer.explorerOpen({ ipaPath });
  if (!res.ok) {
    $('explore-note').textContent = '';
    showError($('explore-result'), res.error);
    renderExploreHint();
    return;
  }
  $('explore-note').textContent = '';
  $('explore-workspace').hidden = false;
  exploreApplyTree(res.data);
}

async function exploreSaveText(content) {
  if (!explore.selectedEntry) return;
  const res = await signer.explorerWrite({ relPath: explore.selectedEntry.path, content });
  if (!res.ok) {
    $('explore-preview-note').textContent = `${res.error.title}. ${res.error.hint}`;
    return;
  }
  explore.dirty = true;
  $('explore-save').hidden = true;
  $('explore-preview-note').textContent = 'Saved.';
  exploreApplyTree(res.data);
}

async function exploreDeleteSelected() {
  if (!explore.selectedEntry) return;
  const res = await signer.explorerDelete({ relPath: explore.selectedEntry.path });
  if (!res.ok) {
    $('explore-preview-note').textContent = `${res.error.title}. ${res.error.hint}`;
    return;
  }
  explore.dirty = true;
  exploreApplyTree(res.data);
}

async function exploreAddFile() {
  const res = await signer.explorerAdd({ destDir: exploreDestDir() });
  if (!res.ok) {
    $('explore-note').textContent = `${res.error.title}. ${res.error.hint}`;
    return;
  }
  if (res.data.canceled) return;
  explore.dirty = true;
  exploreApplyTree(res.data);
}

async function exploreRepackage() {
  explore.repackaging = true;
  renderExploreHint();
  const res = await signer.explorerRepackage();
  explore.repackaging = false;
  renderExploreHint();
  if (!res.ok) { showError($('explore-result'), res.error); return; }
  const d = res.data;
  const reveal = el('button', { type: 'button', text: 'Show in Finder' });
  reveal.addEventListener('click', () => signer.reveal({ target: d.outputPath }));
  const next = el('button', { type: 'button', class: 'primary', text: 'Sign this…' });
  next.addEventListener('click', () => { loadIpa(d.outputPath); showView('sign'); });
  $('explore-result').replaceChildren(
    el('p', { class: 'result-title ok', text: 'Repackaged' }),
    el('p', { class: 'result-path', text: d.outputPath }),
    el('p', { class: 'result-hint', text: 'Not signed yet - send it to Sign before installing.' }),
    el('div', { class: 'row' }, next, reveal),
  );
}

function initExplore() {
  $('explore-choose').addEventListener('click', async () => {
    const r = await signer.chooseIpa();
    if (r.ok && r.data.path) exploreOpenIpa(r.data.path);
  });
  $('explore-add').addEventListener('click', exploreAddFile);
  $('explore-delete').addEventListener('click', exploreDeleteSelected);
  $('explore-repackage').addEventListener('click', exploreRepackage);
  renderExploreHint();
}

// ---------- Analyze (static security checks) ----------
const CATEGORY_LABEL = { trackers: 'Trackers', secrets: 'Hardcoded Secrets', network: 'Network / ATS', permissions: 'Permissions', binary: 'Binary' };
const SEVERITY_ORDER = { high: 0, medium: 1, low: 2, info: 3 };

const analyzeState = { ipaPath: '', running: false, result: null };

function renderAnalyzeSummary() {
  const s = analyzeState.result && analyzeState.result.summary;
  $('analyze-summary').hidden = !s;
  if (!s) return;
  $('analyze-count-total').textContent = s.total;
  $('analyze-count-high').textContent = s.bySeverity.high || 0;
  $('analyze-count-medium').textContent = s.bySeverity.medium || 0;
  $('analyze-count-low').textContent = s.bySeverity.low || 0;
  $('analyze-count-info').textContent = s.bySeverity.info || 0;
}

function renderAnalyzeResults() {
  const box = $('analyze-results');
  const result = analyzeState.result;
  box.hidden = !result;
  if (!result) { box.replaceChildren(); return; }

  const byCategory = new Map();
  for (const f of result.findings) {
    if (!byCategory.has(f.category)) byCategory.set(f.category, []);
    byCategory.get(f.category).push(f);
  }
  const cards = [];
  for (const [category, findings] of byCategory) {
    findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
    const rows = findings.map((f) => el('div', { class: 'finding' },
      el('div', { class: 'finding-head' },
        el('span', { class: `sev sev-${f.severity}`, text: f.severity.toUpperCase() }),
        el('span', { class: 'finding-title', text: f.title })),
      el('p', { class: 'note', text: f.detail }),
      ...(f.source ? [el('p', { class: 'finding-source', text: f.source })] : []),
      ...(f.evidence ? [el('p', { class: 'finding-evidence', text: f.evidence })] : [])));
    cards.push(el('fieldset', { class: 'card' },
      el('legend', {}, document.createTextNode(`${CATEGORY_LABEL[category] || category} `), el('span', { class: 'analyze-category-count', text: `(${findings.length})` })),
      ...rows));
  }
  box.replaceChildren(...cards);
}

function renderAnalyzeHint() {
  $('analyze-run').disabled = !analyzeState.ipaPath || analyzeState.running;
  setButtonLabel($('analyze-run'), analyzeState.running ? 'Analyzing…' : 'Analyze');
  $('analyze-cancel').hidden = !analyzeState.running;
  $('analyze-hint').textContent = !analyzeState.ipaPath
    ? 'Choose an .ipa to start.'
    : analyzeState.running ? 'Analyzing…'
      : analyzeState.result ? `${analyzeState.result.summary.total} finding(s).` : 'Ready to analyze.';
  $('nav-analyze-state').textContent = analyzeState.running ? 'Analyzing…' : analyzeState.result ? `${analyzeState.result.summary.total} findings` : '';
}

async function analyzeChooseIpa() {
  const r = await signer.chooseIpa();
  if (r.ok && r.data.path) analyzeLoadIpa(r.data.path);
}

function analyzeLoadIpa(ipaPath) {
  if (analyzeState.running) return;
  analyzeState.ipaPath = ipaPath;
  analyzeState.result = null;
  $('analyze-path').value = ipaPath;
  $('analyze-note').textContent = '';
  renderAnalyzeSummary();
  renderAnalyzeResults();
  renderAnalyzeHint();
}

async function analyzeRunNow() {
  if (!analyzeState.ipaPath || analyzeState.running) return;
  analyzeState.running = true;
  analyzeState.result = null;
  $('analyze-note').textContent = '';
  $('analyze-progress').hidden = false;
  $('analyze-progress').textContent = 'Starting…';
  renderAnalyzeSummary();
  renderAnalyzeResults();
  renderAnalyzeHint();

  const res = await signer.analyzeRun({ ipaPath: analyzeState.ipaPath });
  analyzeState.running = false;
  $('analyze-progress').hidden = true;
  if (!res.ok) {
    renderAnalyzeHint();
    if (res.error.code === 'CANCELLED') { $('analyze-note').textContent = 'Cancelled.'; return; }
    $('analyze-note').textContent = `${res.error.title}. ${res.error.hint}`;
    return;
  }
  analyzeState.result = res.data;
  renderAnalyzeSummary();
  renderAnalyzeResults();
  renderAnalyzeHint();
}

function initAnalyze() {
  $('analyze-choose').addEventListener('click', analyzeChooseIpa);
  $('analyze-run').addEventListener('click', analyzeRunNow);
  $('analyze-cancel').addEventListener('click', () => signer.cancelSign());
  signer.onAnalyzeProgress((p) => { $('analyze-progress').textContent = `${p.step}${p.status === 'running' ? '…' : ''}`; });
  renderAnalyzeHint();
}

init();
