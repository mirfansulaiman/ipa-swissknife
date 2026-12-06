# Installing IPA Swissknife

## Requirements

| Need | Why |
| --- | --- |
| Mac with Apple Silicon | The packaged app is built for `arm64`. Running from source also works on Intel. |
| macOS with Xcode (or the Xcode command line tools) | Signing uses `codesign`, `security`, `plutil`, `vtool`, `lipo`, `zip` and `unzip`. Installing uses `xcrun simctl` and `xcrun devicectl`. The placeholder method uses `xcodebuild`. |
| Node.js 22 or newer | Only to run from source or build the app. Not needed to run the built `.app`. |
| Free disk space of about 4 times the `.ipa` size | The archive is extracted to a temporary folder while signing. The app checks this before it starts. |
| A signing certificate with its private key, and a provisioning profile | Or an Apple ID signed in to Xcode, so the app can have Xcode create both. See [USAGE.md](USAGE.md). |
| `strings` and `sqlite3` | Analyze reads binary strings; Explore previews SQLite files. Both ship with macOS and the Xcode command line tools. |

The app checks the tools at start-up. The sidebar shows the Xcode version when everything is found; otherwise a banner names what is missing and Start stays disabled.

## Run from source

```sh
cd App
npm install        # installs Electron 45.3.3 and @electron/packager 20.3.0
npm start
```

If `npm start` hangs with no window, the Electron binary was not downloaded during `npm install`. Fetch it with:

```sh
node node_modules/electron/install.js
```

## Build the macOS app

```sh
npm run package
```

Output: `dist/IPA Swissknife-darwin-arm64/IPA Swissknife.app` (about 250 MB, bundle ID `com.ipaswissknife.app`).

The `postpackage` step (`scripts/sign-app.sh`) re-signs the bundle: renaming the Electron bundle invalidates its original signature, and Apple Silicon refuses to run code with an invalid one. It prefers a real identity already on this Mac (`security find-identity -v -p codesigning`) — a free Xcode "Apple Development" certificate counts, no paid Developer Program needed — and falls back to ad-hoc (`--sign -`) only when none is installed. Prefer the real identity: an ad-hoc signature has no Team ID, and the App Store session (`safeStorage`'s Keychain-backed key) does not reliably survive a relaunch without one. Check the result with:

```sh
codesign --verify --deep --strict "dist/IPA Swissknife-darwin-arm64/IPA Swissknife.app"
```

Drag the app to `/Applications`, or run it from `dist`.

### Install on this Mac

```sh
rm -rf "/Applications/IPA Swissknife.app"   # replaces an older copy; quit the app first
ditto "dist/IPA Swissknife-darwin-arm64/IPA Swissknife.app" "/Applications/IPA Swissknife.app"
```

`ditto` keeps the signature and extended attributes intact. Settings, the App Store session and logs live outside the bundle, so they survive the replacement.

### Gatekeeper and distribution

The app is signed with your local Apple Development identity (or ad hoc), not with a Developer ID, and it is not notarized.

- On the Mac that built it, it opens normally.
- Copied to another Mac (download, AirDrop, chat), Gatekeeper blocks it. `spctl --assess` reports `rejected`.
- To distribute it, sign it with a Developer ID Application certificate and notarize it with `notarytool`. An Apple Development certificate cannot do this.
- The signature names the person whose certificate signed it (`codesign -dv` shows it). Anyone you send the app to can read that name.

The app uses the default Electron icon until one is supplied.

### Release archive (.tar.gz)

```sh
npm run bundle                          # package, sign, then build the archive
scripts/build-bundle.sh --skip-build    # reuse the app already in dist/
scripts/build-bundle.sh --keep-signature   # keep your certificate's signature instead of ad hoc
```

Output: `dist/IPA-Swissknife-<version>-arm64.tar.gz` and `dist/IPA-Swissknife-<version>-arm64.tar.gz.sha256`. The version comes from `package.json`. The archive holds `IPA Swissknife.app`, the project `LICENSE`, `THIRD_PARTY_NOTICES.md` (the licenses of the Go modules compiled into the App Store helper, regenerated on every build; `npm run notices` writes it alone), and Electron's `LICENSE.electron` and `LICENSES.chromium.html`.

By default the archived copy is re-signed ad hoc, so `codesign -dv` shows `Signature=adhoc` and no name, e-mail or Team ID: a normal signature exposes the certificate's name and e-mail to every recipient. The app in `dist/` keeps its real signature. Trade-off: without a Team ID, the recipient's App Store session may not survive a relaunch. Before it finishes, the script extracts the archive and checks the app's signature.

Recipients check and open it:

```sh
shasum -a 256 -c IPA-Swissknife-<version>-arm64.tar.gz.sha256
tar -xzf IPA-Swissknife-<version>-arm64.tar.gz
mv "IPA-Swissknife-<version>-arm64/IPA Swissknife.app" /Applications/
```

The app is not notarized, so the first launch needs **System Settings > Privacy & Security > Open Anyway**, as described below.

### Release zip

```sh
cd "dist/IPA Swissknife-darwin-arm64"
ditto -c -k --sequesterRsrc --keepParent "IPA Swissknife.app" "IPA-Swissknife-<version>-arm64.zip"
shasum -a 256 "IPA-Swissknife-<version>-arm64.zip" > "IPA-Swissknife-<version>-arm64.zip.sha256"
```

`ditto` keeps the code signature intact; a plain `zip` can break it. Send the `.sha256` file with the zip so the recipient can check it with `shasum -a 256 -c`.

**Opening a zip that is not notarized** (recipient's Mac, Apple Silicon): unzip, move the app to `/Applications`, then double-click it. macOS refuses the first time. Open **System Settings > Privacy & Security**, choose **Open Anyway** for IPA Swissknife, and confirm. This is macOS's own per-app approval, and it is needed only once per copy. Recipients also need Xcode, plus the decrypt engine they want (see below).

**When a Developer ID is available**, add notarization after `npm run package` (the signing script already prefers a Developer ID identity when one is installed):

```sh
xcrun notarytool store-credentials notary --apple-id <id> --team-id <team>   # once; asks for an app-specific password
ditto -c -k --keepParent "dist/IPA Swissknife-darwin-arm64/IPA Swissknife.app" notarize.zip
xcrun notarytool submit notarize.zip --keychain-profile notary --wait
xcrun stapler staple "dist/IPA Swissknife-darwin-arm64/IPA Swissknife.app"
```

Then build the release zip from the stapled app. Notarization also needs the hardened runtime (`codesign --options runtime`) with the entitlements Electron requires; `scripts/sign-app.sh` does not set that yet.

## App Store helper and decrypt (optional)

The **Acquire** view needs a helper binary built from `helper/`:

```sh
cd App
scripts/build-helper.sh        # needs Go; writes bin/appstore-helper (about 46 MB, git-ignored)
```

`helper/go.mod` pins ipatool's `pkg/appstore` to one commit, and Go downloads the toolchain version it asks for. Rebuild after changing the pin.

Decrypting needs one of two engines:

- **Frida**, on a device: on the Mac, `pip3 install 'frida-tools==17.17.0'` (the version must match frida-server on the guest) and `brew install libimobiledevice` for `iproxy`. On the target: a jailbreak with frida-server running (`Apps/frida-arm64e/frida-ctl status <machine>`).
- **unfairplay**, on this Mac (Apple Silicon): build [github.com/DrWhax/unfairplay](https://github.com/DrWhax/unfairplay) with `go build -o unfairplay ./cmd/unfairplay` and place it (or a symlink) at `~/.local/bin/unfairplay`, or set its path under **Unfairplay location** in the app. It is never bundled. A one-time `setup` per Apple ID, run from the app through macOS's password dialog, saves a model; after that, decrypting needs no password.

## Run the tests

```sh
npm test
```

144 Node tests (`npm test`) and 3 Go tests (`cd helper && go test .`). Signing, Xcode and compiled-fixture tests need macOS with `clang` and the iOS SDK; elsewhere they are skipped, not failed.

End-to-end check against the real window (uses an ad-hoc identity and a synthetic profile, never your keychain):

```sh
SMOKE_OUT=/tmp/ipa-swissknife-smoke npx electron scripts/smoke.js
```

It writes screenshots and `report.json` to that folder.

## Where the app keeps things

| Item | Location |
| --- | --- |
| Log file | `~/Library/Logs/ipa-swissknife/ipa-swissknife.log` (appended, one line per entry) |
| Imported profiles | `~/Library/MobileDevice/Provisioning Profiles/<UUID>.mobileprovision` |
| Profiles it reads | That folder and `~/Library/Developer/Xcode/UserData/Provisioning Profiles` |
| Work folders | `$TMPDIR/ipa-swissknife-*`, removed after every run, success or failure |
| App Store session | `<user data>/appstore/session.enc` and `cookies.enc` (AES-256-GCM), key in `session.key` (Electron safeStorage ciphertext) |
| Downloads, decrypted and repackaged files | `~/Documents/IPA-Swissknife/Downloads`, `…/Decrypted` and `…/Repackaged`, kept |
| Settings (unfairplay path, last-used model) | `<user data>/settings.json` |
| unfairplay models | `~/Library/Application Support/unfairplay/models/*.bin`, owned by unfairplay; this app only reads the list |
| Explore and Analyze work folders | `$TMPDIR/ipa-explorer-*`, `$TMPDIR/ipa-analyze-*`, `$TMPDIR/ipa-swissknife-unfairplay-check-*`, removed when done or on quit |
| Appearance and last view | Browser storage inside the app (per user, non-critical) |

The app stores no passwords. The App Store session is encrypted as above; certificates stay in your keychain.

## Remove

1. Quit the app and delete `IPA Swissknife.app`.
2. Optionally delete `~/Library/Logs/ipa-swissknife` and `~/Library/Application Support/ipa-swissknife` (settings and App Store session).
3. Profiles and certificates are shared with Xcode. Leave them unless you mean to remove them.
