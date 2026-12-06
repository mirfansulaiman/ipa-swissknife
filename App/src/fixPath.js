'use strict';
// macOS launches a GUI app (Finder, Dock, double-click .app) with a minimal
// default PATH (/usr/bin:/bin:/usr/sbin:/sbin). It never runs the user's shell
// profile, so Homebrew (/opt/homebrew/bin), ~/.local/bin, ~/go/bin and the like
// are invisible to every spawn() in this app, even though they work fine from
// Terminal (where npm start inherits the shell's own PATH). This affects every
// external tool, not just one: xcrun, codesign, frida, iproxy, unfairplay.
//
// Fix: ask the user's own login shell for its real PATH once at startup, and
// adopt it. Markers around the output survive a shell that also prints a login
// banner or motd; spawnSync is synchronous because every later spawn() needs
// the corrected PATH already in place, and this runs once before the window
// opens.
const { spawnSync } = require('node:child_process');

const START = '__IPASWISSKNIFE_PATH_START__';
const END = '__IPASWISSKNIFE_PATH_END__';

function fixPath(env = process.env) {
  if (process.platform !== 'darwin') return;
  const shell = env.SHELL || '/bin/zsh';
  let res;
  try {
    res = spawnSync(shell, ['-ilc', `echo ${START}"$PATH"${END}`], { encoding: 'utf8', timeout: 10000 });
  } catch {
    return; // no shell available to ask; keep the default PATH
  }
  const out = (res && res.stdout) || '';
  const match = out.match(new RegExp(`${START}(.*)${END}`, 's'));
  if (!match) return;
  const shellPath = match[1].trim();
  if (!shellPath) return;
  // Union, not replace: keep anything already on PATH that the shell's own
  // profile does not add (e.g. an entry Electron itself prepended).
  const existing = new Set((env.PATH || '').split(':').filter(Boolean));
  const merged = shellPath.split(':').filter(Boolean);
  for (const dir of existing) if (!merged.includes(dir)) merged.push(dir);
  env.PATH = merged.join(':');
}

module.exports = { fixPath };
