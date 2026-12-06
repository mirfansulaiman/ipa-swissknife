# IPA Swissknife

Desktop app that gets an app from the App Store, decrypts it (Frida on a jailbroken target, or unfairplay on this Mac), lets you browse and statically review it, re-signs it with a provisioning profile and certificate from your keychain, and installs it on a simulator or a connected device. Modeled on [ios-app-signer](https://github.com/DanTheMan827/ios-app-signer).

Full documentation: [`../README.md`](../README.md). Change history: [`CHANGELOG.md`](CHANGELOG.md).

## Run

```sh
npm install               # installs Electron 45
npm start
scripts/build-helper.sh   # optional: builds bin/appstore-helper for the Acquire view (needs Go)
npm test                  # 152 checks; signing and fixture tests need macOS with clang
```

## Build the macOS app

```sh
npm run package
```

This writes `dist/IPA Swissknife-darwin-arm64/IPA Swissknife.app` (Apple Silicon, about 250 MB). The `postpackage` step (`scripts/sign-app.sh`) signs it with the first Apple Development, Apple Distribution or Developer ID identity in your keychain, and falls back to ad hoc when there is none. Copy it to `/Applications`. It is not notarized, so Gatekeeper rejects a copy that was downloaded or AirDropped; a copy built on the Mac that runs it opens normally. The app has the default Electron icon until you supply one.

Signing and installing use `codesign`, `security`, `xcrun`, `zip`, `unzip`, `plutil` and `vtool`, so they work on macOS only. On other systems the window opens and Start stays disabled with the reason shown.

## Layout

A sidebar lists six views: Acquire, Sign (Cmd+1), Explore (Cmd+2), Analyze (Cmd+3), Install (Cmd+4) and Activity (Cmd+5). Each view is full height with a fixed header, one scrolling body, and a fixed footer that holds the primary action, so the page itself never scrolls and no control floats over content. A dropped `.ipa` goes to the view that is showing. Below 860 px the sidebar becomes a top bar.

## Flow

1. **Acquire** (optional): sign in to the App Store, search, download a free app. Decrypt it with Frida on a device, or with unfairplay on this Mac; with a saved unfairplay model that is one click, and several files can run at once.
2. **Explore** / **Analyze** (optional): browse and edit the contents and repackage, or run static security checks.
3. **Sign**: choose or drop an `.ipa`, pick a certificate and a profile, optionally set a new bundle ID and display name, and sign. Nine steps report progress; Cancel removes partial files.
4. **Install** on a simulator or device. Pre-checks run first, and the app is looked up on the target afterwards.

## Source

| Path | Role |
| --- | --- |
| `src/signer.js` | Signing pipeline, entitlements from the profile, nested code signed deepest first |
| `src/profiles.js`, `src/identities.js` | Profile and certificate discovery, expiry, certificate-to-profile matching |
| `src/ipa.js` | Archive validation (corruption, zip-slip, escaping links), extraction, repacking |
| `src/devices.js` | Simulator and device listing, install pre-checks, install, post-check |
| `src/dummy.js`, `src/pipeline.js`, `src/xcodeTeams.js` | Placeholder app through Xcode, and the profile-sign-install pipeline |
| `src/appstore.js`, `helper/` | App Store client and its Go helper (ipatool's `pkg/appstore`) |
| `src/decrypt.js`, `src/frida/` | Frida decrypt engine, and the shared `stillEncrypted()` check |
| `src/unfairplay.js` | unfairplay decrypt engine: setup, models, pre/post checks, error mapping |
| `src/macho.js` | Mach-O encryption info, slice patching, section listing |
| `src/explorer.js` | Explore sessions: tree, typed preview, edit, repackage |
| `src/analyze.js` | Analyze checks and false-positive filters |
| `src/settings.js`, `src/fixPath.js`, `src/system.js`, `src/logger.js`, `src/exec.js`, `src/errors.js`, `src/plist.js` | Settings file, login-shell `PATH`, tool check, log, tool runner, error mapping, plist I/O |
| `main.js`, `preload.js`, `renderer/` | Electron shell and UI |
| `scripts/smoke.js` | Drives the real window end to end and saves screenshots |

Run the smoke check with `SMOKE_OUT=/some/folder npx electron scripts/smoke.js`. It swaps in an ad-hoc identity and a synthetic profile, so it never touches your keychain.

## Placeholder app (certificate and profile from Xcode)

**Profile guide** (or **No certificate? Create one with Xcode** under Certificate) offers a second route to a certificate and profile, without the Apple Developer portal. The app writes a small placeholder iOS project, then runs `xcodebuild -allowProvisioningUpdates -allowProvisioningDeviceRegistration` on it. Xcode, using the Apple ID already signed in under Settings, Accounts, registers the App ID, creates the development certificate and downloads the profile. The app then selects them and fills in the placeholder bundle ID.

- This app never sees an Apple ID or password. It only reads which teams Xcode lists.
- The signed app gets the placeholder bundle ID, so it installs as a separate app. Push, app groups, associated domains and Sign in with Apple stop working, and extensions are removed because the profile covers only that ID.
- A free Apple ID gets 7-day profiles and 10 new App IDs per week. An existing valid profile for the same bundle ID is reused, so repeat runs do not spend an App ID.
- Not exercised against a real Apple account in the test suite. Tests cover the project (it compiles to an iOS device app), the flow with Xcode replaced, and every error mapping.

## Limits

- A device `.ipa` cannot run on a simulator. The app detects this from the binary and blocks the install with an explanation.
- A profile only covers the devices listed in it. The install pre-check compares the device UDID with the profile.
- Real-device install uses `xcrun devicectl device install app`. It is written to Apple's documented interface but has not been run against a physical iPhone here.
- unfairplay needs an Apple Silicon Mac, a model from the same Apple ID that bought the `.ipa`, and a generic arm64 app binary.
- Re-sign, decrypt and analyze only apps you own or are authorized to test.
