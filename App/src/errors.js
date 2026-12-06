'use strict';
// Maps raw tool output to a stable code, a short title and resolution guidance.
// Rules are ordered: the first match wins, so specific causes come before broad ones.

const RULES = [
  {
    code: 'NOT_MACOS',
    test: /requires macos/i,
    title: 'Signing needs macOS',
    hint: 'codesign, security and xcrun only exist on macOS. Run this app on a Mac with Xcode command line tools.',
  },
  {
    code: 'XCODE_NO_ACCOUNT',
    test: /No Account for Team|no accounts? (are )?(added|found|configured)|Add a new account|No signing certificate.*(account|team)/i,
    title: 'Xcode is not signed in for this team',
    hint: 'Open Xcode, then Settings, then Accounts, add your Apple ID and pick the team. Come back and try again.',
  },
  {
    code: 'XCODE_SESSION',
    test: /session (has )?expired|sign in again|authentication (failed|error)|invalid (credentials|session)|Apple ID.*(locked|disabled)/i,
    title: 'Xcode needs you to sign in again',
    hint: 'In Xcode, open Settings, then Accounts, select the Apple ID and sign in again. This app never sees your password.',
  },
  {
    code: 'APPID_LIMIT',
    test: /maximum number of (registered )?App IDs|exceeded the maximum|reached the (maximum|limit)|too many App IDs/i,
    title: 'Apple App ID limit reached',
    hint: 'A free Apple ID can register 10 App IDs per week. Reuse an existing placeholder bundle ID, wait a week, or use a paid developer account.',
  },
  {
    code: 'BUNDLE_TAKEN',
    test: /is not available|Failed Registering Bundle Identifier|cannot be registered to your development team|already (been )?(taken|registered)/i,
    title: 'That bundle ID is taken',
    hint: 'Bundle IDs are unique across Apple. Choose a different placeholder bundle ID, for example one with your name in it.',
  },
  {
    code: 'DEVICE_NEEDED',
    test: /team has no devices|no devices .*(provisioning|register)|Connect a device to use for development/i,
    title: 'Apple needs one registered device',
    hint: 'A development profile lists devices. Connect an iPhone (or the vphone guest), unlock it, choose it in the device list and try again.',
  },
  {
    code: 'AGREEMENT',
    test: /Program License Agreement|agreement .*(accept|update)|accept .*agreement/i,
    title: 'Apple agreement needs accepting',
    hint: 'Sign in at developer.apple.com, accept the latest agreement, then try again.',
  },
  {
    code: 'CERT_EXPIRED',
    test: /CSSMERR_TP_CERT_EXPIRED|certificate has expired|certificate .* expired/i,
    title: 'Signing certificate expired',
    hint: 'Create a new certificate in Xcode (Settings > Accounts > Manage Certificates) or the Apple Developer portal, then regenerate the provisioning profile with it.',
  },
  {
    code: 'PROFILE_EXPIRED',
    test: /profile .* expired|provisioning profile has expired/i,
    title: 'Provisioning profile expired',
    hint: 'Open the profile guide, regenerate the profile in the Apple Developer portal and import the new file.',
  },
  {
    code: 'KEYCHAIN_LOCKED',
    test: /errSecInternalComponent|User interaction is not allowed|errSecAuthFailed/i,
    title: 'Keychain refused the signing key',
    hint: 'Unlock the login keychain (Keychain Access, or: security unlock-keychain ~/Library/Keychains/login.keychain-db), then try again. If a prompt appears, choose Always Allow for codesign.',
  },
  {
    code: 'NO_IDENTITY',
    test: /no identity found|could not find identity|The specified item could not be found in the keychain/i,
    title: 'Signing identity not found',
    hint: 'The certificate or its private key is not in this Mac\'s keychain. Import the .p12 file, or create a new certificate in Xcode.',
  },
  {
    code: 'ENTITLEMENTS_MISMATCH',
    test: /entitlements? .*(not permitted|do not match|not allowed)|Disallowed by .*profile|doesn't match the entitlements/i,
    title: 'Entitlements do not match the profile',
    hint: 'The profile does not grant a capability the app requests. Use a profile whose App ID has the same capabilities.',
  },
  {
    code: 'DEVICE_LOCKED',
    test: /device is locked|passcode|unlock the device/i,
    title: 'Device is locked',
    hint: 'Unlock the iPhone and keep the screen on, then retry the install.',
  },
  {
    code: 'DEVELOPER_MODE',
    test: /developer mode/i,
    title: 'Developer Mode is off on the device',
    hint: 'On the device: Settings > Privacy & Security > Developer Mode, turn it on and restart.',
  },
  {
    code: 'DEVICE_NOT_TRUSTED',
    test: /not paired|trust this computer|pairing/i,
    title: 'Device does not trust this Mac',
    hint: 'Connect the cable, unlock the device and tap Trust. In Xcode, open Window > Devices and Simulators to confirm pairing.',
  },
  {
    code: 'DEVICE_NOT_CONNECTED',
    test: /no devices|device .* (not connected|unavailable)|could not find device|is not connected/i,
    title: 'Device not connected',
    hint: 'Connect the device by cable or enable network debugging in Xcode, then refresh the device list.',
  },
  {
    code: 'DEVICE_NOT_IN_PROFILE',
    test: /device .* not (included|in) .*profile|ApplicationVerificationFailed|profile .* does not include .*device/i,
    title: 'Device is not listed in the profile',
    hint: 'Add the device UDID to the profile in the Apple Developer portal, download it again and re-sign.',
  },
  {
    code: 'SIMULATOR_PLATFORM',
    test: /incompatible with .*simulator|built for iOS|platform .*not .*simulator|Mach-O .*iOS/i,
    title: 'Build is for devices, not the simulator',
    hint: 'A device .ipa cannot run on a simulator. Build with -sdk iphonesimulator, or install on a real device.',
  },
  {
    code: 'SIMULATOR_BOOT',
    test: /Unable to boot|Invalid device state|current state: Shutdown/i,
    title: 'Simulator is not booted',
    hint: 'Boot the simulator (xcrun simctl boot <id>) or pick one that is already running.',
  },
  {
    code: 'CORRUPT_IPA',
    test: /End-of-central-directory|not a valid zip|zipfile is empty|cannot find zipfile|bad zipfile|bad CRC|invalid compressed data|checksum|unexpected end of|Zip file is corrupt|does not look like a zip/i,
    title: 'The .ipa file is damaged',
    hint: 'Download or export the .ipa again. The archive could not be read as a zip file.',
  },
  {
    code: 'INVALID_IPA',
    test: /no payload|no \.app|Info\.plist (is )?missing|not an ios app/i,
    title: 'Not a valid iOS app archive',
    hint: 'An .ipa must contain Payload/<Name>.app. Check that you selected the exported .ipa, not a different zip.',
  },
  {
    code: 'UNSAFE_ARCHIVE',
    test: /unsafe path|path traversal|escapes/i,
    title: 'Archive contains unsafe paths',
    hint: 'The archive tries to write outside its folder. It was rejected for your safety.',
  },
  {
    code: 'DISK_FULL',
    test: /No space left on device|ENOSPC|disk space/i,
    title: 'Not enough disk space',
    hint: 'Free space on the volume used for the work folder (an .ipa expands to several times its size), then retry.',
  },
  {
    code: 'PROFILE_INVALID',
    test: /profile .* (invalid|could not be (decoded|parsed))|cms|decode/i,
    title: 'Provisioning profile is invalid',
    hint: 'The file could not be decoded as a .mobileprovision. Download it again from the Apple Developer portal.',
  },
];

class AppError extends Error {
  constructor(code, title, hint, detail) {
    super(title);
    this.name = 'AppError';
    this.code = code;
    this.title = title;
    this.hint = hint || '';
    this.detail = detail || '';
  }
  toJSON() {
    return { code: this.code, title: this.title, hint: this.hint, detail: this.detail };
  }
}

function explain(input) {
  if (input instanceof AppError) return input.toJSON();
  const text = typeof input === 'string' ? input : (input && (input.stderr || input.message)) || String(input);
  for (const rule of RULES) {
    if (rule.test.test(text)) {
      return { code: rule.code, title: rule.title, hint: rule.hint, detail: text.trim().slice(0, 1200) };
    }
  }
  return {
    code: 'UNKNOWN',
    title: 'Something went wrong',
    hint: 'Open the log for the full tool output. If the cause is unclear, copy the log when asking for help.',
    detail: text.trim().slice(0, 1200),
  };
}

// Throw with the friendly mapping applied to raw tool output.
function fail(raw) {
  const e = explain(raw);
  return new AppError(e.code, e.title, e.hint, e.detail);
}

module.exports = { AppError, explain, fail };
