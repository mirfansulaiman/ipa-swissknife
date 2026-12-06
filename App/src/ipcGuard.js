'use strict';
const { fileURLToPath } = require('node:url');
const path = require('node:path');

// True only when an IPC call comes from the app's own renderer page. Navigation
// and new windows are already blocked in main.js; this stops any other frame
// (an injected iframe, a future webview) from reaching the privileged handlers.
function isTrustedSender(frame, expectedFile) {
  if (!frame || typeof frame.url !== 'string') return false;
  let url;
  try {
    url = new URL(frame.url);
  } catch {
    return false;
  }
  if (url.protocol !== 'file:') return false;
  return path.resolve(fileURLToPath(url)) === path.resolve(expectedFile);
}

module.exports = { isTrustedSender };
