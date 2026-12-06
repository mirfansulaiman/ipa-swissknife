'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { run } = require('./exec');

const TOOLS = ['codesign', 'security', 'xcrun', 'zip', 'unzip', 'plutil', 'vtool', 'lipo'];

function findExecutable(name, pathVar = process.env.PATH || '') {
  for (const dir of pathVar.split(path.delimiter)) {
    if (!dir) continue;
    const full = path.join(dir, name);
    try {
      fs.accessSync(full, fs.constants.X_OK);
      return full;
    } catch {
      // keep looking
    }
  }
  return null;
}

async function checkEnvironment() {
  const platform = process.platform;
  if (platform !== 'darwin') {
    return {
      platform,
      supported: false,
      reason: 'Signing and installing use codesign, security and xcrun, which only exist on macOS. You can browse here, but Start stays disabled.',
      tools: [],
      xcode: null,
    };
  }
  const tools = TOOLS.map((name) => ({ name, path: findExecutable(name) }));
  let xcode = null;
  const sel = await run('xcode-select', ['-p']);
  if (sel.code === 0) {
    const v = await run('xcodebuild', ['-version']);
    xcode = { path: sel.stdout.trim(), version: v.code === 0 ? v.stdout.split('\n')[0].trim() : '' };
  }
  const missing = tools.filter((t) => !t.path).map((t) => t.name);
  const supported = missing.length === 0 && Boolean(xcode);
  return {
    platform,
    supported,
    reason: supported
      ? ''
      : !xcode
        ? 'Xcode command line tools are not installed. Run xcode-select --install, or install Xcode.'
        : `Missing tools: ${missing.join(', ')}. Install the Xcode command line tools.`,
    tools,
    xcode,
  };
}

module.exports = { checkEnvironment, findExecutable };
