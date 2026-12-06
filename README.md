# IPA Swissknife

IPA Swissknife is a macOS desktop app for iOS app security testing. In one window it gets an
iOS app from the App Store, decrypts it, lets you browse and statically review it, re-signs it
with your own certificate and profile, and installs it on a simulator or a test device.

![Sign view, dark theme](Docs/images/sign-dark.png)

## Contents

- [What it is](#what-it-is)
- [Why we need it](#why-we-need-it)
- [Objectives](#objectives)
- [Features](#features)
- [Screenshots](#screenshots)
- [How it works](#how-it-works)
- [Installation](#installation)
- [Usage](#usage)
- [Dependencies and tools](#dependencies-and-tools)
- [Status](#status)
- [Limits worth knowing first](#limits-worth-knowing-first)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [Inspiration](#inspiration)
- [Credits](#credits)
- [License](#license)

## What it is

A desktop app built with Electron. Its Go helper talks to the App Store, and every other step
runs Apple's own command-line tools. It covers the work a mobile tester does before dynamic
testing can start:

| Step | What the app does |
| --- | --- |
| Acquire | Signs in to the App Store, searches and downloads free apps |
| Decrypt | Removes FairPlay encryption with Frida on a jailbroken device, or with unfairplay on this Mac |
| Explore | Browses the `.ipa`, previews plists, text and SQLite, edits files and repackages |
| Analyze | Runs static checks for trackers, secrets, ATS and network settings, permissions and packed binaries |
| Sign | Re-signs with a certificate from the keychain and a provisioning profile, optionally with a new bundle ID |
| Install | Installs on a simulator or a device, with checks before and after |

## Why we need it

Testing an iOS app usually means chaining five or six separate tools: ipatool to download,
frida-ios-dump or a similar script to decrypt, `unzip` and a plist editor to look inside,
grep to search for secrets, then iOS App Signer or `codesign` by hand to re-sign, and `xcrun`
to install. Each hand-off is a chance to get it wrong. A wrong entitlement or the wrong profile
makes an app crash on launch with no clear reason, and a device `.ipa` on a simulator fails
the same way.

IPA Swissknife puts that chain in one place and checks each step:

- The common errors become clear messages with a fix. These include an expired profile, a
  device missing from the profile, a simulator/device mismatch and a still-encrypted binary.
- Signing reads entitlements from the profile and signs nested code deepest first, so the
  result runs.
- Secrets stay safe. The App Store session is encrypted on disk, the Mac password goes only to
  macOS's own prompt, and Xcode does any Apple ID sign-in.
- Every tool line lands in one Activity log, so a failed run can be diagnosed afterwards.

## Objectives

1. **One workflow, from store to device.** Getting an app ready for testing should take minutes
   and need no scripting.
2. **No silent failure.** Every step checks its input and output, and every error names its
   cause and fix.
3. **Safe by design.** The window is sandboxed and isolated, and no tool runs through a shell.
   Hostile archives are refused, and nothing destructive happens without confirmation.
4. **Low barrier.** A free Apple ID is enough: Xcode can create the certificate and profile
   for you.
5. **Testable.** The core logic is plain Node with 154 automated tests, plus 3 Go tests and an
   end-to-end run of the real window.

## Features

| Area | Highlights |
| --- | --- |
| **Acquire** | App Store sign-in with two-factor support, an encrypted session and one-click sign-out; search; download of free apps |
| **Decrypt** | Two engines: Frida on a jailbroken device or vphone guest, or unfairplay on an Apple Silicon Mac. With a saved unfairplay model it is one click, and several files can run in one batch. Already-decrypted files are skipped and the output is checked again |
| **Explore** | File tree by category (libraries, resources, other); preview of text, JSON, plist and SQLite; edit text, JSON and plist; add and delete files; repackage an unsigned `.ipa` |
| **Analyze** | Original heuristic checks loosely organized around OWASP MASTG categories: trackers, secrets (redacted evidence), ATS and cleartext URLs, `NS*UsageDescription` permissions, binary entropy. False-positive filters, severity and source file for each finding. Nothing is fetched from the network |
| **Sign** | Certificates from the keychain with expiry; profiles from Xcode's folders with type, team, devices and a 14-day expiry warning. Optional new bundle ID and display name; optional removal of extensions. Nine steps with live progress; Cancel removes partial files |
| **Certificate and profile from Xcode** | Builds a small placeholder project that Xcode signs. Xcode registers the App ID, creates the certificate and downloads the profile with the Apple ID already signed in, so this app never sees the password |
| **Install** | Simulators through `simctl`, devices through `devicectl`. Pre-checks block installs that cannot work (wrong platform, device not in the profile, expired profile, unsigned file). A post-check confirms the app is on the target |
| **Activity** | Every step and tool line, copy or save to a file, and an append-only log on disk |
| **Interface** | Light, dark and system themes; keyboard shortcuts Cmd+1 to Cmd+5; drag and drop; measured WCAG 2 contrast; a top bar below 860 px |

## Screenshots

These come from the automated end-to-end run (`scripts/smoke.js`), which uses a synthetic
fixture app, an ad-hoc identity and a test profile.

| Acquire (light) | Sign, ready (dark) |
| --- | --- |
| ![Acquire view: Apple ID sign-in, search and decrypt engine choice](Docs/images/acquire-light.png) | ![Sign view with certificate and profile chosen](Docs/images/sign-dark.png) |

**Sign, finished:** the signed file with Install and Show in Finder actions.

![Sign view after a successful signing](Docs/images/sign-done-dark.png)

## How it works

### Workflow

![Workflow: Acquire, Decrypt with Frida or unfairplay, optional Explore and Analyze, Sign, Install](Docs/images/workflow.svg)

### Architecture

![Architecture: sandboxed renderer, main process with IPC sender check, plain Node core modules, external tools](Docs/images/architecture.svg)

The renderer reaches the main process only through a small preload bridge. The main process
accepts calls only from the app's own page and validates every argument. It then calls plain
Node modules in `App/src/`, which run external tools with argument arrays and never a shell.
Security controls and how to report a vulnerability: [SECURITY.md](SECURITY.md).

## Installation

Requirements: macOS on Apple Silicon, Xcode (or the command line tools), and Node.js 22 or
later. Full details, first launch and removal: [INSTALL.md](Docs/INSTALL.md).

```sh
cd App
npm install                # Electron 45.3.3 and @electron/packager 20.3.0
npm start                  # run from source
scripts/build-helper.sh    # optional: App Store helper for Acquire (needs Go)
npm run package            # build and sign dist/IPA Swissknife-darwin-arm64/IPA Swissknife.app
```

The built app is signed with your Apple Development identity when there is one (a free Xcode
certificate counts), otherwise ad hoc. It is not notarized, so other Macs ask for approval in
System Settings > Privacy & Security on first launch.

Optional decrypt engines:

- **Frida:** `pip3 install 'frida-tools==17.17.0'` (must match frida-server on the device) and
  `brew install libimobiledevice` for `iproxy`. The device needs a jailbreak with frida-server
  running.
- **unfairplay:** build it from [its repository](https://github.com/DrWhax/unfairplay) and put
  the binary in `~/.local/bin/unfairplay`, or set its path in the app.

## Usage

Step-by-step guides for every workflow are in [USAGE.md](Docs/USAGE.md). The short version:

1. **Acquire** (optional): sign in, search, download. Pick Frida or unfairplay and decrypt.
2. **Explore** or **Analyze** (optional): look inside, edit and repackage, or run the static
   checks.
3. **Sign** (Cmd+1): choose or drop an `.ipa`, then pick a certificate and a profile. No
   certificate? Use **Create one with Xcode**. Click **Sign .ipa**.
4. **Install** (Cmd+4): pick a simulator or device. The pre-checks run, the app installs, and
   the app confirms it is on the target.
5. **Activity** (Cmd+5): read or save the full log when something fails.

Use it only for apps you own or are authorized to test.

## Dependencies and tools

### Bundled with the app

| Component | Version | Role |
| --- | --- | --- |
| [Electron](https://www.electronjs.org/) | 45.3.3 | Desktop shell |
| [@electron/packager](https://github.com/electron/packager) | 20.3.0 | Builds the `.app` (build time only) |
| [ipatool](https://github.com/majd/ipatool) `pkg/appstore` | pinned commit in `helper/go.mod` | App Store sign-in, search and download, inside the Go helper |
| [byteness/keyring](https://github.com/byteness/keyring) | 1.9.0 | Keyring interface used by the helper |
| [schollz/progressbar](https://github.com/schollz/progressbar) | 3.19.1 | Download progress in the helper |
| Go | 1.26.11 | Builds `bin/appstore-helper` |

### Used from the system

| Tool | Used for |
| --- | --- |
| Xcode: `codesign`, `security`, `xcrun simctl`, `xcrun devicectl`, `xcodebuild`, `vtool`, `lipo` | Signing, keychain, install, placeholder provisioning |
| macOS: `zip`, `unzip`, `plutil`, `strings`, `sqlite3`, `osascript` | Archives, plists, Analyze strings, SQLite preview, elevated unfairplay setup |
| [Frida](https://frida.re/) (`frida-tools` 17.17.0) and Python 3 | Decrypt on a jailbroken device (`src/frida/`) |
| [libimobiledevice](https://libimobiledevice.org/) `iproxy` | USB port forwarding to the device |
| [unfairplay](https://github.com/DrWhax/unfairplay) | Decrypt on this Mac |

### Development and security gates

`node:test` (built in), `go test`, [Semgrep](https://semgrep.dev/),
[Gitleaks](https://github.com/gitleaks/gitleaks), `npm audit` and
[govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck). Run them all with
`npm run scan`.

## Status

- Version 1.1.0 (2026-12-02), Electron 45.3.3, packaged for Apple Silicon (`arm64`).
- 154 Node tests and 3 Go tests pass, including real ad-hoc signing of a compiled fixture app and Analyze/unfairplay runs on a real compiled fixture `.ipa`. An end-to-end run drives the real window and saves screenshots.
- Not yet confirmed live by the test suite: an App Store sign-in and download, a Frida decrypt, an unfairplay decrypt with a model from the wrong Apple ID (its error text comes from the tool's source), a real-device install through `devicectl`, and the real Xcode call that creates a certificate and profile. All are covered by tests with the external tool replaced.
- The built `.app` is signed with a real identity when one exists on the build Mac (a free Xcode "Apple Development" certificate counts — any Apple ID, no paid Developer Program needed), falling back to ad-hoc otherwise. Either way it is not notarized: it opens on a Mac that trusts that identity or built it; other Macs block it. A real identity (not ad-hoc) is also needed for the App Store session to survive a relaunch.

## Limits worth knowing first

- Signing and installing need macOS with Xcode. On other systems the window opens, explains why, and keeps Start disabled.
- A device `.ipa` cannot run on a simulator. The app reads the binary's platform and stops with an explanation instead of installing something that will crash.
- Entitlements come from the profile only. Capabilities the profile lacks (push, app groups, associated domains, Sign in with Apple) stop working in the re-signed app.
- Re-sign only apps you own or are authorized to test.
- **Tested on one environment only.** IPA Swissknife was built and tested on the author's own laptop, set up from a standard macOS golden image:

  | Component | Version |
  | --- | --- |
  | Mac | Apple M1 Pro (`arm64`) |
  | macOS | 27.0.1 (build 26A434) |
  | Xcode | 27.2 (build 27B52) |
  | iOS Simulator runtime | iOS 26.2 (23C54) |
  | Node.js | 24.15.0 |
  | Electron | 45.3.3 |
  | Go (App Store helper) | 1.26.11 |
  | frida-tools | 17.17.0 |

  Other macOS or Xcode versions have not been tested. Apple changes the output of `codesign`, `xcrun devicectl` and `xcodebuild` between releases, so on older or newer versions some steps may fail or report errors differently. Intel Macs are not supported: the app is built for Apple Silicon only. If something breaks on your setup, open an issue with your macOS and Xcode versions (`sw_vers`, `xcodebuild -version`) and the Activity log.

## Documentation

| Document | What it covers |
| --- | --- |
| [Docs/INSTALL.md](Docs/INSTALL.md) | Requirements, running from source, building the `.app` and the release archive, first launch, removal |
| [Docs/USAGE.md](Docs/USAGE.md) | Every workflow, step by step: acquire and decrypt, sign, explore, analyze, create a certificate and profile with Xcode, install, delete and recreate |
| [App/CHANGELOG.md](App/CHANGELOG.md) | What changed, and why |
| [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) | How to contribute; how to report a vulnerability |

## Contributing

The full guide is in [CONTRIBUTING.md](CONTRIBUTING.md). In short:

1. Set up: `cd App && npm install`, then `npm test` and `(cd helper && go test ./...)`.
2. Write the test first (Red-Green-Refactor). Never weaken a test to make it pass.
3. Keep logic in `App/src/` (no `electron` import), wiring in `main.js`, and rendering in
   `renderer/`. Validate every IPC argument in the main process.
4. Before a release, run `npm run lint`, `npm test`, the smoke run, and `npm run scan`.
5. Update `App/CHANGELOG.md` and the docs. Write commits as
   `<type>(ipa-swissknife): <description>`.

Report security issues privately, as described in [SECURITY.md](SECURITY.md), not in a public issue.

## Inspiration

IPA Swissknife would not exist without two projects. Thank you to their authors.

- **[iOS App Signer](https://github.com/DanTheMan827/ios-app-signer)** by
  [DanTheMan827](https://github.com/DanTheMan827). The original macOS app for re-signing `.ipa`
  files with your own certificate and profile. The Sign workflow and its interface are modeled
  on it; IPA Swissknife adds profile management, certificate and profile creation through
  Xcode, and install checks before and after each install. No code was copied.
- **[unfairplay](https://github.com/DrWhax/unfairplay)** by [DrWhax](https://github.com/DrWhax).
  Decrypts FairPlay-protected iOS apps on an Apple Silicon Mac, with no jailbroken device. It is
  the on-Mac decrypt engine in Acquire. It runs as an external tool you install yourself and is
  not bundled; the app's error messages follow the tool's own source.

## Credits

IPA Swissknife also stands on the work of these projects. Thank you to their authors and
contributors.

| Project | Author | How it is used |
| --- | --- | --- |
| [ipatool](https://github.com/majd/ipatool) | Majd Alfhaily | Its `pkg/appstore` package powers App Store sign-in, search and download in the Go helper |
| [Frida](https://frida.re/) | Ole André Vadla Ravnås and contributors | Runtime for the on-device decrypt agent |
| [OWASP MASTG](https://mas.owasp.org/MASTG/) | OWASP Mobile Application Security project | The categories that organize the Analyze checks. The checks are original code and do not implement MASTG test IDs |
| [Electron](https://www.electronjs.org/) | OpenJS Foundation and contributors | Desktop shell |
| [libimobiledevice](https://libimobiledevice.org/) | libimobiledevice project | `iproxy` for device connections |
| [byteness/keyring](https://github.com/byteness/keyring), [schollz/progressbar](https://github.com/schollz/progressbar) | their maintainers | Go helper libraries |

Each project keeps its own license; see its repository. The licenses of every Go module compiled
into the App Store helper are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## License

[MIT](LICENSE). © 2026 [github.com/mirfansulaiman](https://github.com/mirfansulaiman).

Use it only on apps you own or are authorized to test.

---

Made with [Claude](https://claude.com/claude-code) ❤️
