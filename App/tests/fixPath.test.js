'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { fixPath } = require('../src/fixPath');

test('fixPath: a Finder-style minimal PATH picks up the login shell\'s real one', () => {
  const env = { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', SHELL: process.env.SHELL || '/bin/zsh' };
  fixPath(env);
  // The real PATH on this machine, as seen from a Bash-tool-style shell, was
  // shown to include ~/.local/bin; the login shell asked here should agree.
  assert.ok(env.PATH.includes('.local/bin') || env.PATH.includes('/opt/homebrew/bin'), env.PATH);
});

test('fixPath: non-darwin is a no-op', () => {
  const env = { PATH: '/usr/bin', platform: 'linux' };
  const before = env.PATH;
  const realPlatform = Object.getOwnPropertyDescriptor(process, 'platform');
  Object.defineProperty(process, 'platform', { value: 'linux', configurable: true });
  try {
    fixPath(env);
  } finally {
    Object.defineProperty(process, 'platform', realPlatform);
  }
  assert.equal(env.PATH, before);
});

test('fixPath: an existing PATH entry the shell profile does not add survives', () => {
  const env = { PATH: '/usr/bin:/a/custom/only/here/dir', SHELL: process.env.SHELL || '/bin/zsh' };
  fixPath(env);
  assert.ok(env.PATH.split(':').includes('/a/custom/only/here/dir'));
});
