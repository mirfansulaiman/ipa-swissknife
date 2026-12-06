# Using IPA Swissknife

The window has a sidebar with six views (Acquire, Sign, Explore, Analyze, Install, Activity). Each view has a fixed header, one scrolling body, and a footer holding its main button.

| View | Shortcut | Purpose |
| --- | --- | --- |
| Sign | Cmd+1 | Choose the `.ipa`, certificate and profile, then sign |
| Explore | Cmd+2 | Browse, preview, lightly edit, and repackage an `.ipa`'s contents |
| Analyze | Cmd+3 | Static heuristic security checks on an `.ipa` |
| Install | Cmd+4 | Install a signed `.ipa` on a simulator or device |
| Activity | Cmd+5 | Step list and the full log |

Acquire has no menu shortcut yet (existing gap, not specific to Explore/Analyze).

Under each sidebar item is its current state, for example "Needs 2 items", "Signed", "Choose a target", or an error count. Other shortcuts: Cmd+O opens an `.ipa`, Cmd+Shift+I imports a profile. Below 860 px wide, the sidebar becomes a top bar.

## 1. Sign an .ipa

1. **Input file.** Click **Choose .ipa…** or drop a file on the window. The app checks the archive (zip integrity, `Payload/<Name>.app`, no unsafe paths) and shows the app facts. Read **Built for**:
   - *iOS devices*: for real devices.
   - *iOS Simulator*: runs only on simulators.
   - *macOS (not an iOS build)*: not an iOS app.
2. **Certificate.** Pick a signing certificate. The note shows its type and expiry. If the list is empty, see section 2.
3. **Provisioning profile.** Pick a profile. Profiles that fit the app's bundle ID are listed first. The note shows type, team, allowed bundle ID, expiry and device count. Disabled entries are expired or were made for another certificate.
4. **App details** (optional):
   - **New bundle ID.** Leave empty to keep the app's own ID. Set it when the profile allows a different ID. Extension IDs that start with the old ID are renamed to match.
   - **Display name.** The name under the icon.
   - **Remove app extensions and the Watch app.** Needed when the profile covers only one bundle ID and the app has extensions.
   - **Output file.** Defaults to `<name>-signed.ipa` next to the input.
5. Click **Sign .ipa**. The footer shows progress; the Activity view shows each step and every tool line. **Cancel** stops at the next tool call and leaves no output file.

When it finishes, a banner shows the output path with **Install…** and **Show in Finder**.

### The nine signing steps

1. Check input file
2. Check signing assets (expiry, certificate in profile, disk space)
3. Extract app
4. Inspect app (bundle ID against the profile)
5. Prepare app (old signature removed, Info.plist changes, extensions, profile embedded)
6. Sign components (frameworks, dylibs, extensions; deepest first)
7. Sign app
8. Verify signature (`codesign --verify --deep --strict`, and the application identifier)
9. Package .ipa

### Common decisions

| Situation | What to do |
| --- | --- |
| "Bundle ID does not match the profile" | Enter a new bundle ID inside the profile's pattern, or pick another profile. |
| "An app extension does not match the profile" | Tick **Remove app extensions**, or use a wildcard profile (`TEAMID.*`) together with a new bundle ID under it. |
| "App contains a Watch app" | Tick **Remove app extensions**. A Watch app needs its own profile. |
| Profile expires soon | A yellow note appears 14 days before expiry. Signed apps stop launching after that date. |

## 2. Get a certificate and profile with Xcode

Use this when you have no certificate or profile, or the profile does not cover the app.

1. Sign in to Xcode once: **Xcode, Settings, Accounts, +**, add your Apple ID.
2. In IPA Swissknife, click **Create one with Xcode** in the Certificate card, or **Profile guide** in the Profile card.
3. In **Let Xcode create them**:
   - **Team.** Teams signed in to Xcode. The note says whether it is a free or paid team.
   - **Device to register** (optional). Connected, unlocked devices. A development profile installs only on devices it lists.
   - **Placeholder bundle ID.** A suggested ID such as `com.ipasigner.d<teamid>`. Bundle IDs are unique across Apple; change it if taken.
4. Click **Create with Xcode**. The app writes a small iOS project and runs `xcodebuild -allowProvisioningUpdates -allowProvisioningDeviceRegistration`. Xcode registers the App ID, creates a development certificate if none is usable, and downloads the profile. The first run may show a keychain prompt.
   When a device is chosen, the placeholder app is also installed on it after the build, so the device holds the profile. **Do not uninstall it.** A device drops a profile when the last app using it is removed, and IPA Swissknife never uninstalls anything. If a valid profile already exists, no build runs and the placeholder is not installed; use **Recreate with Xcode** to install it on a new device.
5. On success the dialog closes. The new certificate and profile are selected, **New bundle ID** is filled with the placeholder ID, and **Remove app extensions** is ticked if the app has any.

What this means for the signed app:

- It installs as a separate app with the placeholder ID. The original app and its data are untouched.
- Push, app groups, associated domains and Sign in with Apple stop working.
- A free Apple ID gets 7-day profiles and 10 new App IDs per week. If a valid profile already exists for the placeholder ID, the button says **Use existing profile** and no App ID is spent.

### Profile, sign and install in one run

`pipeline:run` does what Xcode does for Run on device: create or reuse the placeholder profile with the target device registered, re-sign the `.ipa` with the placeholder bundle ID, install it, and check the app is present. If a reused profile does not list the device, it is recreated once. A device target must be connected and trusted so its UDID is known; a simulator needs no registration. This is available to the main process now; the window has no button for it yet.

The Apple Developer portal route is under **Use the Apple Developer portal instead** in the same dialog.

## 2a. Get an app from the App Store (Acquire)

Use this only for apps you are authorised to test. Everything in this view runs on the Mac except the decrypt step, which uses the target device.

1. Open **Acquire**. Enter the Apple ID e-mail and password and click **Sign in**. If Apple asks for a verification code, a code field appears: enter the six digits and sign in again. A dedicated test account is safer, because Apple may rate-limit or lock accounts used this way. The first sign-in downloads parts of Apple's macOS restore image into `~/Library/Caches` (it needs access to `updates.cdn-apple.com`) and can take a while.
2. The session is kept, encrypted, until it expires or you click **Sign out and delete session**. Sign out deletes the stored password, token and cookies.
3. **Search** by app name, choose a result, and click **Download**. Only free apps work; a free app you do not own yet is obtained automatically. The file is saved to `~/Documents/IPA-Swissknife/Downloads` and kept.
4. A store download is FairPlay-encrypted. In **Decrypt**, choose an engine:
   - **Frida, on a target device**: choose a connected jailbroken device or vphone guest with frida-server running. The app is installed on the target, started under Frida, read from memory, and written to `~/Documents/IPA-Swissknife/Decrypted/<bundle id>-<version>-decrypted.ipa`. The app is left installed; only its process is stopped.
   - **unfairplay, on this Mac**: no device needed, but it needs an Apple Silicon Mac with "Install iPhone & iPad Apps" enabled and the Mac's **native** App Store app (not this app's Acquire sign-in) signed in to the **same Apple ID**. [github.com/DrWhax/unfairplay](https://github.com/DrWhax/unfairplay) — build it with `go build -o unfairplay ./cmd/unfairplay` and put it at `~/.local/bin/unfairplay` (or set its path under **Unfairplay location**); its CLI is confirmed against a real build.

     **Already have a saved model?** Then decrypting needs nothing else: no setup, no password, no device. The card says **Ready: N saved models**, keeps **Set up unfairplay** collapsed, and **Decrypt** works straight away. The only requirements left are that the model comes from the same Apple ID that bought the `.ipa`, and that the `.ipa` is still FairPlay-encrypted. **Decrypt model** preselects the model you used last (or **Use the newest saved model** if that one is gone).

     Before running the tool, Decrypt checks the archive's own Mach-O headers (`cryptid`). An `.ipa` with nothing encrypted stops in seconds with **Already decrypted** instead of a confusing tool failure. **Check only (dry run)** runs `unfairplay verify` with the chosen model and writes nothing; use it to confirm a model fits an `.ipa` before a long decrypt. It takes about as long as a real decrypt, so it is not run automatically.

     **No model yet?** Expand **Set up unfairplay** (it opens on its own when no model exists) and do this once per Apple ID:
     1. **Open App Store…** opens the real native App Store app (its catalog cannot be embedded here). Find an app listed as iPhone/iPad only (no Mac screenshots on its store page — the curated "iPhone & iPad Apps on Mac" section is one place to look), install it, open it once.
     2. Click **Refresh** so the installed-apps list picks it up. This app only lists apps it can verify are the right kind: ones with a `Wrapper/*.app` inside, the same check `unfairplay` itself makes — a native/Catalyst Mac app (like Microsoft OneNote) never appears here.
     3. Pick it, click **Set up with this app**. macOS's own password dialog appears (`osascript … with administrator privileges`, the same consented-elevation pattern Homebrew's and Docker Desktop's installers use) — the password goes to that system dialog, never through this app. The exact command is also shown under **Run it yourself in Terminal instead**, if you'd rather not grant elevation here.
     4. Setup saves a model under `~/Library/Application Support/unfairplay/models/`. It covers the whole Apple ID's enrollment, not just the app you used — one setup, then decrypt anything from that account.
     5. **Decrypt model** then appears above the setup steps, listing each saved model as `<selector> · size · date`, so you can pick a specific one if you've set up more than once.
5. Click **Decrypt**. The result offers **Sign this…**, **Explore…** and **Analyze…** to send the decrypted file straight to that view, plus **Show in Finder**.

**Several files at once:** **Choose .ipa…** accepts more than one file, and you can also drop several `.ipa` files onto the Acquire view. They are decrypted one after another with the chosen engine and model, and the result lists each file with its own outcome and buttons. **Cancel** stops the running file and skips the rest. **Check only (dry run)** works on a single file only.

**Dropping files:** an `.ipa` dropped on the window goes to the view that is showing: Acquire queues it for decrypt, Explore opens it, Analyze loads it, and any other view sends it to Sign. Other file types dropped outside Sign are ignored.

Extensions and frameworks the app never loads stay encrypted and are listed in the result. Extensions are removed anyway when you sign with the placeholder profile. With unfairplay, the decrypted file is checked again with the same `cryptid` test after the tool reports success; anything still encrypted is listed as a warning.

## 2b. Explore an .ipa

Use this to inspect or lightly modify an `.ipa`'s contents directly, without a separate unzip step.

1. Open **Explore**, click **Choose .ipa…**. The file is extracted to a work folder; **Total files**, **Library**, **Resource**, and **Other** counts appear (library = `.dylib`/`.a` files and anything inside `Frameworks`, `.framework`, or `.appex`; resource = common UI/asset/text formats; other = everything else, including the main executable).
2. **Contents** lists every file and folder. Click a file to preview it:
   - **plist**: shown and edited as pretty-printed JSON (binary plists round-trip back to binary; XML plists stay XML).
   - **JSON**: shown and edited as text; invalid JSON is refused on save with the parse error.
   - Text-like files (`.txt`, `.md`, `.strings`, `.xml`, source files, …): shown and edited as plain monospaced text. There is no syntax highlighting yet, just raw text.
   - **SQLite databases**: detected by content, not filename, so a `.db`, `.sqlite`, or extensionless file is still recognized. Up to 50 tables are listed, each with its columns and the first 50 rows, read-only.
   - Anything else, or anything over 2 MB: reported as binary/too large, with its size, no preview or edit.
3. **Save** appears once you edit a text/JSON/plist file; it writes back to the extracted copy, not the original `.ipa`. **Delete** removes the selected file or folder (folders are removed recursively). **Add file…** picks a file from disk and copies it in - next to the selected folder, or next to the selected file's folder, or at the root if nothing is selected.
4. Once anything has changed, **Repackage…** in the footer becomes available. It zips the extracted folder into a new, unsigned `.ipa` under `~/Documents/IPA-Swissknife/Repackaged/<name>-modified.ipa` and offers **Sign this…**, the same handoff Acquire's Decrypt uses. Repackaging does not sign or re-sign anything by itself - send the result to **Sign** first.

Only one `.ipa` is open in Explore at a time; choosing another closes the first and discards its (already-saved-to-work-folder) edits unless you repackaged first.

## 2c. Analyze an .ipa

Static, heuristic security checks, loosely organised around OWASP MSTG-iOS's own categories. This is **not** an implementation of MSTG's test-case IDs or a formal audit, and none of its output should be treated as a confirmed finding without a human reviewing the evidence shown.

1. Open **Analyze**, click **Choose .ipa…**, then **Analyze**. A progress line names the current step (Extract, Read Info.plist, Scan binary strings, Trackers, Secrets, Network / ATS, Permissions, Binary entropy); **Cancel** stops it at the next safe point.
2. Results are grouped into cards by category, each finding tagged **HIGH**, **MEDIUM**, **LOW**, or **INFO**:
   - **Trackers**: known third-party analytics/tracking SDKs found either as a bundled framework or a matching string in the main binary. A small, non-exhaustive signature list (Firebase, Facebook, AppsFlyer, Adjust, Branch, Mixpanel, Amplitude, Segment, Sentry, Bugsnag, AppLovin, Unity Ads, Vungle, ironSource, Google Mobile Ads, Kochava). Presence alone is not a violation.
   - **Hardcoded Secrets**: known secret patterns (AWS/Google/Slack/Stripe/GitHub keys, PEM private keys, JWTs, Firebase database URLs) found in the binary's strings, plus a generic high-entropy scan (capped at 20) for token-looking strings no named pattern matched. Evidence is redacted to a few characters at each end.
   - **Network / ATS**: `NSAppTransportSecurity` settings from Info.plist (global ATS disable, per-domain insecure-HTTP exceptions, weak minimum TLS, missing forward secrecy) plus literal `http://` URLs found in the binary (localhost excluded).
   - **Permissions**: every declared `NS*UsageDescription` key, flagging an empty description (App Store requires a real one) and - if any tracker was detected - a missing `NSUserTrackingUsageDescription` (App Tracking Transparency consent prompt).
   - **Binary**: Mach-O section entropy (`__text`/`__const`/`__cstring`/`__data`, sampled up to 1 MB each) over 7.5 bits/byte, which can indicate compression, encryption, or obfuscation - informational only, not proof of anything by itself.
3. Nothing here is fetched from a network service: every check runs locally, against this one `.ipa`, using only `strings` (already on macOS) plus this app's own Mach-O/plist code.

## 3. Install

1. Open the **Install** view. After signing, **Signed .ipa** is already filled. To install another file, click **Choose .ipa…**. A note shows the app, version, bundle ID, build type and whether it carries a profile.
2. Pick a **Target**. Devices come from `devicectl`, simulators from `simctl`. **Refresh** reloads the list.
3. Click **Install**. The **Checks** card lists each pre-check and the post-check.

| Pre-check | Fails when |
| --- | --- |
| Build targets the simulator / a device | A device build goes to a simulator, or a simulator build to a device |
| Device is connected | The device is not reachable |
| Device trusts this Mac | Pairing was not accepted on the device |
| App is signed | The `.ipa` has no embedded profile (real devices only) |
| Profile is valid | The embedded profile has expired |
| Device allowed by profile | The device UDID is not in the profile, or it is an App Store profile |
| OS version is supported | The target's iOS is older than the app's minimum |

Eligibility is judged from the `.ipa`'s own embedded profile, not from the profile chosen in the Sign view. Simulators are booted when needed. After installing, the app looks the bundle ID up on the target and reports **App present on target**.

## 4. Delete and recreate

| Action | Where | Effect |
| --- | --- | --- |
| Delete a profile | **Delete…** in the Profile card | Moves every stored copy to the Trash. Recoverable. The profile stays valid at Apple, and apps already signed keep working. |
| Delete a certificate | **Delete…** in the Certificate card | Removes the certificate and its private key from the login keychain. **Cannot be undone.** Apps already signed keep working, but you can no longer sign with it. It is not revoked at Apple. |
| Recreate a profile | Profile guide, tick **Replace the existing profile for this bundle ID**, then **Recreate with Xcode** | Moves the stored copy to the Trash and has Xcode fetch a fresh one. Choose a device to add it. |
| Recreate a certificate | Delete it, then **Create with Xcode** | Xcode creates a new one when no usable certificate exists. |

Both deletes ask for confirmation in a system dialog with **Cancel** as the default. To revoke a certificate at Apple, use **Xcode, Settings, Accounts, Manage Certificates**.

## 5. Activity and logs

- The Activity view lists the steps of the last run and every log line, labeled INFO, WARN, ERROR or TOOL.
- **Follow output** keeps the newest line in view. **Copy** copies the log; **Save…** writes it to a file.
- Errors in the Sign view have a **View log** button.
- The same lines are appended to `~/Library/Logs/ipa-swissknife/ipa-swissknife.log`.

## 6. Appearance

The sidebar's **Appearance** menu offers System, Light and Dark. System follows macOS. The choice is remembered.
