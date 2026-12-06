'use strict';
// Static analysis of an .ipa, loosely organised around OWASP MSTG-iOS's own
// categories (trackers, hardcoded secrets, network/ATS, platform permissions).
// This is NOT an implementation of MSTG's actual test-case IDs or scoring -
// it is a small, original set of heuristic checks inspired by that structure,
// built from first principles (no third-party rule set or signature feed was
// fetched or adapted; see the commit this file first appeared in for why).
// Every finding is heuristic: flag for human review, never a certainty.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const ipa = require('./ipa');
const macho = require('./macho');
const { run: spawn } = require('./exec');

let nextId = 1;
function finding(category, severity, title, detail, evidence, source) {
  return { id: nextId++, category, severity, title, detail, evidence: evidence || '', source: source || '' };
}

// ---------- Trackers ----------
// Common, publicly documented SDK names - not exhaustive, and matching a name
// does not by itself prove data is sent anywhere; it only says the SDK is
// present in the package.
const TRACKER_SIGNATURES = [
  { name: 'Firebase Analytics', frameworks: ['FirebaseAnalytics', 'FirebaseCore'], markers: ['FIRAnalytics', 'GoogleService-Info'] },
  { name: 'Firebase Crashlytics', frameworks: ['FirebaseCrashlytics'], markers: ['com.crashlytics'] },
  { name: 'Facebook SDK', frameworks: ['FBSDKCoreKit', 'FBSDKLoginKit'], markers: ['FBSDKAppEvents'] },
  { name: 'Facebook Audience Network', frameworks: ['FBAudienceNetwork'], markers: ['FBAdView'] },
  { name: 'AppsFlyer', frameworks: ['AppsFlyerLib'], markers: ['AppsFlyer'] },
  { name: 'Adjust', frameworks: ['Adjust', 'AdjustSdk'], markers: ['adjust.com'] },
  { name: 'Branch', frameworks: ['Branch'], markers: ['branch.io'] },
  { name: 'Mixpanel', frameworks: ['Mixpanel'], markers: ['mixpanel.com'] },
  { name: 'Amplitude', frameworks: ['Amplitude'], markers: ['amplitude.com'] },
  { name: 'Segment', frameworks: ['Segment', 'Analytics'], markers: ['cdn-settings.segment.com'] },
  { name: 'Sentry', frameworks: ['Sentry'], markers: ['sentry.io'] },
  { name: 'Bugsnag', frameworks: ['Bugsnag'], markers: ['bugsnag.com'] },
  { name: 'AppLovin', frameworks: ['AppLovinSDK'], markers: ['applovin.com'] },
  { name: 'Unity Ads', frameworks: ['UnityAds'], markers: ['unityads.unity3d.com'] },
  { name: 'Vungle', frameworks: ['VungleSDK', 'Vungle'], markers: ['vungle.com'] },
  { name: 'ironSource', frameworks: ['IronSource'], markers: ['supersonicads.com', 'ironsrc'] },
  { name: 'Google Mobile Ads (AdMob)', frameworks: ['GoogleMobileAds'], markers: ['googleadservices.com', 'admob.com'] },
  { name: 'Kochava', frameworks: ['Kochava'], markers: ['kochava.com'] },
];

function detectTrackers(appPath, stringsOutput, binaryName = '(main binary)') {
  const out = [];
  const frameworksDir = path.join(appPath, 'Frameworks');
  let installed = [];
  try { installed = fs.readdirSync(frameworksDir); } catch { /* no Frameworks dir */ }
  for (const sig of TRACKER_SIGNATURES) {
    const viaFramework = installed.find((f) => sig.frameworks.some((name) => f.toLowerCase().includes(name.toLowerCase())));
    const viaMarker = sig.markers.find((m) => stringsOutput.includes(m));
    if (!viaFramework && !viaMarker) continue;
    const source = viaFramework ? `Frameworks/${viaFramework}` : binaryName;
    const evidence = viaFramework ? `Frameworks/${viaFramework}` : `string "${viaMarker}" in the main binary`;
    out.push(finding('trackers', 'info', `${sig.name} detected`, 'A known third-party tracking/analytics SDK is bundled. Presence alone is not a violation - check it against the app\'s privacy manifest and disclosed data collection.', evidence, source));
  }
  return out;
}

// ---------- Hardcoded secrets ----------
const SECRET_PATTERNS = [
  { name: 'AWS Access Key ID', severity: 'high', re: /AKIA[0-9A-Z]{16}/g },
  { name: 'Google API Key', severity: 'high', re: /AIza[0-9A-Za-z\-_]{35}/g },
  { name: 'Slack Token', severity: 'high', re: /xox[baprs]-[0-9A-Za-z-]{10,48}/g },
  { name: 'Stripe Live Secret Key', severity: 'high', re: /sk_live_[0-9A-Za-z]{10,}/g },
  { name: 'Stripe Live Publishable Key', severity: 'medium', re: /pk_live_[0-9A-Za-z]{10,}/g },
  { name: 'GitHub Token', severity: 'high', re: /gh[pousr]_[A-Za-z0-9]{36,}/g },
  { name: 'Private Key', severity: 'high', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g },
  { name: 'JWT', severity: 'medium', re: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, validate: isLikelyJwt },
  { name: 'Firebase Database URL', severity: 'low', re: /https:\/\/[a-z0-9-]+\.firebaseio\.com/g },
];

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ENTROPY_CANDIDATE_RE = /^[A-Za-z0-9+/=_-]{20,100}$/;
const MAX_ENTROPY_FINDINGS = 20;
// Tokens that look high-entropy by charset but are known noise sources, not secrets:
// Swift/C++ name-mangling prefixes, placeholder/sample values from docs and templates,
// and a run of 6+ identical characters (classic "XXXXXXXX" placeholder key).
const MANGLED_SYMBOL_RE = /^(_?\$s|_T0|__Z|_OBJC_)/;
const PLACEHOLDER_TOKEN_RE = /example|placeholder|sample|dummy|changeme|yourapikey|your_api_key|insert_.*_here|xxxxxxxx/i;
const REPEATED_RUN_RE = /(.)\1{5,}/;
// A pure-alnum CamelCase token ending in a common type-name suffix is a
// Swift/ObjC class, protocol or method name readable straight out of the
// binary's metadata - not a secret, however high its char-entropy reads.
const CODE_SYMBOL_RE = /^[A-Za-z][A-Za-z0-9]*(Impl|Manager|Controller|Delegate|Protocol|Helper|Service|Provider|Factory|Builder|Config|Handler|Coordinator|Presenter|ViewModel|Repository|Adapter|Wrapper|Client|Store|Model|View)$/;
function looksLikePlaceholder(token) {
  return MANGLED_SYMBOL_RE.test(token) || PLACEHOLDER_TOKEN_RE.test(token) || REPEATED_RUN_RE.test(token) || CODE_SYMBOL_RE.test(token);
}

function shannonEntropy(str) {
  const freq = new Map();
  for (const ch of str) freq.set(ch, (freq.get(ch) || 0) + 1);
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function scanSecrets(stringsOutput, binaryName = '(main binary)') {
  const out = [];
  const matchedSpans = new Set();
  for (const pattern of SECRET_PATTERNS) {
    const allMatches = (stringsOutput.match(pattern.re) || [])
      .filter((m) => !looksLikePlaceholder(m))
      .filter((m) => !pattern.validate || pattern.validate(m));
    const unique = [...new Set(allMatches)];
    for (const m of unique.slice(0, 10)) {
      matchedSpans.add(m);
      out.push(finding('secrets', pattern.severity, `${pattern.name} found in binary`, 'A string matching this secret pattern is embedded directly in the app. Rotate it if it is real, and load secrets at runtime from a server instead.', redact(m), binaryName));
    }
    if (unique.length > 10) out.push(finding('secrets', pattern.severity, `${pattern.name}: ${unique.length - 10} more not shown`, 'Only the first 10 matches per pattern are listed.', '', binaryName));
  }

  let entropyCount = 0;
  for (const line of stringsOutput.split('\n')) {
    if (entropyCount >= MAX_ENTROPY_FINDINGS) break;
    const token = line.trim();
    if (!ENTROPY_CANDIDATE_RE.test(token) || UUID_RE.test(token) || matchedSpans.has(token) || looksLikePlaceholder(token)) continue;
    const entropy = shannonEntropy(token);
    if (entropy < 4.0) continue;
    out.push(finding('secrets', 'medium', 'Possible high-entropy secret', `Entropy ${entropy.toFixed(2)} bits/char over ${token.length} characters. May be a token/key, or just a hash or identifier - needs a human look.`, token, binaryName));
    entropyCount += 1;
  }
  if (entropyCount >= MAX_ENTROPY_FINDINGS) out.push(finding('secrets', 'info', 'High-entropy scan capped', `Stopped after ${MAX_ENTROPY_FINDINGS} candidates to keep the report readable.`, '', binaryName));
  return out;
}

// A string matching the eyJ...eyJ...sig shape is only a JWT if its header
// actually base64url-decodes to JSON carrying "alg" - otherwise it is just
// two base64 blobs joined by dots (a common false-positive shape).
function isLikelyJwt(token) {
  const header = token.split('.', 1)[0];
  try {
    const json = Buffer.from(header, 'base64url').toString('utf8');
    const parsed = JSON.parse(json);
    return typeof parsed === 'object' && parsed !== null && 'alg' in parsed;
  } catch {
    return false;
  }
}

function redact(s) {
  if (s.length <= 12) return s;
  return `${s.slice(0, 6)}…${s.slice(-4)} (${s.length} chars)`;
}

// ---------- Network / App Transport Security ----------
// XML/plist namespace and DTD URLs that show up verbatim in every iOS app's
// binary (Info.plist schema refs, NSXML namespaces) but are never fetched at
// runtime - a top false-positive source for naive http:// string scans.
const NETWORK_ALLOWLIST_RE = /^http:\/\/(www\.w3\.org|www\.apple\.com\/DTDs|schemas\.openxmlformats\.org|purl\.org|json-schema\.org|schemas\.xmlsoap\.org)\//i;
// A raw "%" followed by a letter is a printf/NSString format specifier
// (%@, %d, %s, ...), not percent-encoding - these are URL *templates* found
// in strings, not literal hardcoded endpoints.
const FORMAT_SPECIFIER_RE = /%[a-zA-Z@]/;
function analyzeNetwork(info, stringsOutput, binaryName = '(main binary)') {
  const out = [];
  const ats = info.NSAppTransportSecurity;
  if (!ats) {
    out.push(finding('network', 'info', 'App Transport Security: no exceptions declared', 'No NSAppTransportSecurity key in Info.plist, so the default (ATS enforced, HTTPS required) applies.', '', 'Info.plist'));
  } else {
    if (ats.NSAllowsArbitraryLoads === true) {
      out.push(finding('network', 'high', 'ATS disabled globally', 'NSAllowsArbitraryLoads is true: all network traffic, including plain HTTP, is permitted app-wide.', 'Info.plist > NSAppTransportSecurity > NSAllowsArbitraryLoads', 'Info.plist'));
    }
    if (ats.NSAllowsArbitraryLoadsInWebContent === true) {
      out.push(finding('network', 'medium', 'ATS disabled for web content', 'NSAllowsArbitraryLoadsInWebContent is true: WebViews may load plain HTTP.', 'Info.plist > NSAppTransportSecurity > NSAllowsArbitraryLoadsInWebContent', 'Info.plist'));
    }
    const domains = ats.NSExceptionDomains || {};
    for (const [domain, rule] of Object.entries(domains)) {
      if (rule.NSExceptionAllowsInsecureHTTPLoads === true || rule.NSThirdPartyExceptionAllowsInsecureHTTPLoads === true) {
        out.push(finding('network', 'medium', `Insecure HTTP allowed for ${domain}`, 'This domain is explicitly exempted from ATS and may be reached over plain HTTP.', `Info.plist > NSAppTransportSecurity > NSExceptionDomains > ${domain}`, 'Info.plist'));
      }
      if (rule.NSExceptionMinimumTLSVersion && /^TLSv1(\.0|\.1)?$/.test(rule.NSExceptionMinimumTLSVersion)) {
        out.push(finding('network', 'medium', `Weak minimum TLS version for ${domain}`, `Minimum TLS version is set to ${rule.NSExceptionMinimumTLSVersion}.`, `Info.plist > NSAppTransportSecurity > NSExceptionDomains > ${domain}`, 'Info.plist'));
      }
      if (rule.NSExceptionRequiresForwardSecrecy === false) {
        out.push(finding('network', 'low', `Forward secrecy not required for ${domain}`, 'NSExceptionRequiresForwardSecrecy is false for this domain.', `Info.plist > NSAppTransportSecurity > NSExceptionDomains > ${domain}`, 'Info.plist'));
      }
    }
  }

  const urls = [...new Set((stringsOutput.match(/https?:\/\/[^\s"'<>]+/g) || []))];
  const insecure = urls.filter((u) => u.startsWith('http://')
    && !/^http:\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0)/.test(u)
    && !NETWORK_ALLOWLIST_RE.test(u)
    && !FORMAT_SPECIFIER_RE.test(u));
  for (const u of insecure.slice(0, 20)) {
    out.push(finding('network', 'medium', 'Plain-HTTP endpoint referenced in binary', 'A literal http:// URL is embedded in the executable.', u, binaryName));
  }
  if (insecure.length > 20) out.push(finding('network', 'info', `${insecure.length - 20} more plain-HTTP endpoints not shown`, 'Only the first 20 are listed.', '', binaryName));
  return out;
}

// ---------- Platform permissions ----------
const PERMISSION_KEYS = {
  NSCameraUsageDescription: 'Camera',
  NSMicrophoneUsageDescription: 'Microphone',
  NSPhotoLibraryUsageDescription: 'Photo Library (read)',
  NSPhotoLibraryAddUsageDescription: 'Photo Library (write)',
  NSLocationWhenInUseUsageDescription: 'Location (when in use)',
  NSLocationAlwaysAndWhenInUseUsageDescription: 'Location (always)',
  NSLocationAlwaysUsageDescription: 'Location (always, legacy)',
  NSContactsUsageDescription: 'Contacts',
  NSCalendarsUsageDescription: 'Calendar',
  NSRemindersUsageDescription: 'Reminders',
  NSBluetoothAlwaysUsageDescription: 'Bluetooth',
  NSBluetoothPeripheralUsageDescription: 'Bluetooth (legacy)',
  NSMotionUsageDescription: 'Motion & Fitness',
  NSHealthShareUsageDescription: 'Health (read)',
  NSHealthUpdateUsageDescription: 'Health (write)',
  NSSpeechRecognitionUsageDescription: 'Speech Recognition',
  NSFaceIDUsageDescription: 'Face ID',
  NSUserTrackingUsageDescription: 'App Tracking Transparency (cross-app tracking)',
  NSLocalNetworkUsageDescription: 'Local Network',
  NSAppleMusicUsageDescription: 'Apple Music / Media Library',
  NSSiriUsageDescription: 'Siri',
};

function analyzePermissions(info, trackerFindings) {
  const out = [];
  let hasTrackingDescription = false;
  for (const [key, label] of Object.entries(PERMISSION_KEYS)) {
    if (!(key in info)) continue;
    const text = info[key];
    if (key === 'NSUserTrackingUsageDescription') hasTrackingDescription = true;
    if (!text || !String(text).trim()) {
      out.push(finding('permissions', 'high', `${label}: empty usage description`, `${key} is present but empty. App Store review requires a real, non-empty explanation shown to the user.`, key, 'Info.plist'));
    } else {
      out.push(finding('permissions', 'info', `${label} declared`, String(text), key, 'Info.plist'));
    }
  }
  const trackersDetected = trackerFindings.length > 0;
  if (trackersDetected && !hasTrackingDescription) {
    out.push(finding('permissions', 'high', 'Trackers present without an ATT consent prompt', `${trackerFindings.length} tracking/analytics SDK(s) were detected, but no NSUserTrackingUsageDescription is declared. If this app tracks users across other companies' apps/sites, Apple's App Tracking Transparency requires that prompt.`, 'Info.plist (missing NSUserTrackingUsageDescription)', 'Info.plist'));
  }
  return out;
}

// ---------- Binary entropy ----------
const ENTROPY_SECTIONS = new Set(['__text', '__const', '__cstring', '__data']);
const MAX_SECTION_SAMPLE = 1 << 20; // 1 MiB
// A tiny section's entropy is dominated by sampling noise - a 40-byte section
// can easily read >7.5 bits/byte by chance, with nothing to do with packing.
const MIN_SECTION_SIZE_FOR_ENTROPY = 512;

function byteEntropy(buf) {
  const freq = new Array(256).fill(0);
  for (const b of buf) freq[b] += 1;
  let entropy = 0;
  for (const count of freq) {
    if (!count) continue;
    const p = count / buf.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function analyzeBinaryEntropy(mainBinary, binaryName = path.basename(mainBinary)) {
  const out = [];
  let slices;
  try { slices = macho.readFileSlices(mainBinary); } catch { return out; }
  const fd = fs.openSync(mainBinary, 'r');
  try {
    for (const slice of slices) {
      let sections;
      try { sections = macho.readSlice(mainBinary, slice); } catch { continue; }
      for (const section of sections) {
        if (!ENTROPY_SECTIONS.has(section.sectname.trim()) || section.size < MIN_SECTION_SIZE_FOR_ENTROPY) continue;
        const sampleSize = Math.min(section.size, MAX_SECTION_SAMPLE);
        const buf = Buffer.alloc(sampleSize);
        fs.readSync(fd, buf, 0, sampleSize, section.offset);
        const entropy = byteEntropy(buf);
        if (entropy > 7.5) {
          out.push(finding(
            'binary',
            'info',
            `High entropy in ${section.segname.trim()},${section.sectname.trim()}`,
            `${entropy.toFixed(2)} bits/byte over ${sampleSize < section.size ? `the first ${sampleSize} of ` : ''}${section.size} bytes. Near-random data can mean compression, encryption, or obfuscation - not necessarily a problem, but worth a manual look.`,
            `${section.segname.trim()},${section.sectname.trim()} @ offset ${section.offset}`,
            binaryName,
          ));
        }
      }
    }
  } finally {
    fs.closeSync(fd);
  }
  return out;
}

function summarize(findings) {
  const byCategory = {};
  const bySeverity = {};
  for (const f of findings) {
    byCategory[f.category] = (byCategory[f.category] || 0) + 1;
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
  }
  return { total: findings.length, byCategory, bySeverity };
}

async function run(ipaPath, { workRoot = os.tmpdir(), signal, onProgress = () => {} } = {}) {
  nextId = 1;
  onProgress({ step: 'Extract', status: 'running' });
  const work = fs.mkdtempSync(path.join(workRoot, 'ipa-analyze-'));
  try {
    const appPath = await ipa.extractIpa(ipaPath, path.join(work, 'x'), { signal });
    onProgress({ step: 'Extract', status: 'done' });

    onProgress({ step: 'Read Info.plist', status: 'running' });
    const info = await ipa.readInfoPlist(appPath);
    const summary = await ipa.inspectApp(appPath);
    onProgress({ step: 'Read Info.plist', status: 'done' });

    onProgress({ step: 'Scan binary strings', status: 'running' });
    const mainBinary = summary.executable ? path.join(appPath, summary.executable) : null;
    let stringsOutput = '';
    if (mainBinary && fs.existsSync(mainBinary)) {
      const res = await spawn('strings', ['-a', mainBinary], { signal });
      stringsOutput = res.code === 0 ? res.stdout : '';
    }
    onProgress({ step: 'Scan binary strings', status: 'done' });

    const binaryName = summary.executable || '(main binary)';

    onProgress({ step: 'Trackers', status: 'running' });
    const trackerFindings = detectTrackers(appPath, stringsOutput, binaryName);
    onProgress({ step: 'Trackers', status: 'done' });

    onProgress({ step: 'Secrets', status: 'running' });
    const secretFindings = scanSecrets(stringsOutput, binaryName);
    onProgress({ step: 'Secrets', status: 'done' });

    onProgress({ step: 'Network / ATS', status: 'running' });
    const networkFindings = analyzeNetwork(info, stringsOutput, binaryName);
    onProgress({ step: 'Network / ATS', status: 'done' });

    onProgress({ step: 'Permissions', status: 'running' });
    const permissionFindings = analyzePermissions(info, trackerFindings);
    onProgress({ step: 'Permissions', status: 'done' });

    onProgress({ step: 'Binary entropy', status: 'running' });
    const entropyFindings = mainBinary && fs.existsSync(mainBinary) ? analyzeBinaryEntropy(mainBinary, binaryName) : [];
    onProgress({ step: 'Binary entropy', status: 'done' });

    const findings = [...trackerFindings, ...secretFindings, ...networkFindings, ...permissionFindings, ...entropyFindings];
    return {
      bundleId: summary.bundleId,
      name: summary.name,
      version: summary.version,
      generatedAt: new Date().toISOString(),
      summary: summarize(findings),
      findings,
    };
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

module.exports = {
  run, detectTrackers, scanSecrets, analyzeNetwork, analyzePermissions, analyzeBinaryEntropy,
  shannonEntropy, byteEntropy, TRACKER_SIGNATURES, SECRET_PATTERNS, PERMISSION_KEYS,
  looksLikePlaceholder, isLikelyJwt,
};
