'use strict';
// Small persisted key/value file for user preferences that aren't already
// covered by something else (nativeTheme owns its own persistence). The
// caller supplies the file path (main.js resolves it via app.getPath so this
// module never requires electron and stays testable with plain node).
const fs = require('node:fs');
const path = require('node:path');

function readSettings(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return {};
  }
}

function writeSettings(file, patch) {
  const next = { ...readSettings(file), ...patch };
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(next, null, 2));
  return next;
}

module.exports = { readSettings, writeSettings };
