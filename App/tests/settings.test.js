'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { readSettings, writeSettings } = require('../src/settings');
const { tmpDir } = require('./helpers');

test('settings: readSettings returns {} for a missing or corrupt file', () => {
  const dir = tmpDir('ipaswissknife-settings-');
  assert.deepEqual(readSettings(path.join(dir, 'missing.json')), {});
  const bad = path.join(dir, 'bad.json');
  fs.writeFileSync(bad, 'not json');
  assert.deepEqual(readSettings(bad), {});
});

test('settings: writeSettings creates parent directories and merges with what is already there', () => {
  const dir = tmpDir('ipaswissknife-settings-');
  const file = path.join(dir, 'nested', 'settings.json');
  writeSettings(file, { a: 1 });
  writeSettings(file, { b: 2 });
  assert.deepEqual(readSettings(file), { a: 1, b: 2 });
});

test('settings: a later write can null out a previously set key', () => {
  const dir = tmpDir('ipaswissknife-settings-');
  const file = path.join(dir, 'settings.json');
  writeSettings(file, { unfairplayPath: '/opt/unfairplay' });
  writeSettings(file, { unfairplayPath: null });
  assert.equal(readSettings(file).unfairplayPath, null);
});
