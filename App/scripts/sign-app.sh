#!/bin/sh
# Signs the packaged app. Prefers a real identity (free "Apple Development"
# certs count, via Xcode + any Apple ID, no paid Developer Program needed)
# over ad-hoc (--sign -): an ad-hoc signature has no Team ID, and macOS's
# Keychain ACL binds safeStorage's encryption key to the signing identity,
# which has been observed flaky for persistence across relaunches on ad-hoc
# builds. Falls back to ad-hoc when no real identity is installed, so the
# build still works with nothing set up.
set -eu
APP="dist/IPA Swissknife-darwin-arm64/IPA Swissknife.app"

IDENTITY=$("$(dirname "$0")/find-identity.sh")

if [ -n "$IDENTITY" ]; then
  echo "signing with: $IDENTITY"
  codesign --force --deep --sign "$IDENTITY" "$APP"
else
  echo "no real signing identity found (Xcode > Settings > Accounts, sign in with any Apple ID); falling back to ad-hoc"
  codesign --force --deep --sign - "$APP"
fi
