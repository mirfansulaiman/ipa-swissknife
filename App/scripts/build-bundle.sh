#!/bin/sh
# Builds a distributable archive of the app:
#   dist/IPA-Swissknife-<version>-arm64.tar.gz  and its .sha256
#
# usage: scripts/build-bundle.sh [--skip-build] [--keep-signature]
#   --skip-build       reuse the app already in dist/ instead of running npm run package
#   --keep-signature   ship the app with the signature from scripts/sign-app.sh. By
#                      default the archived copy is re-signed ad hoc, so no
#                      certificate name, e-mail or Team ID is in a public download.
#                      Trade-off of ad hoc: the App Store session may not survive a
#                      relaunch on the recipient's Mac.
#
# The archive holds IPA Swissknife.app, the project LICENSE, THIRD_PARTY_NOTICES.md
# (regenerated from the built helper), and Electron's LICENSE and
# LICENSES.chromium.html. The app in dist/ keeps its own signature.
set -eu
cd "$(dirname "$0")/.."

fail() { echo "build-bundle: $*" >&2; exit 1; }
[ "$(uname -s)" = Darwin ] || fail "macOS only (needs codesign)"

NAME="IPA Swissknife"
VERSION=$(node -p "require('./package.json').version")
OUT="dist/$NAME-darwin-arm64"
APP="$OUT/$NAME.app"
BASE="IPA-Swissknife-$VERSION-arm64"
TGZ="dist/$BASE.tar.gz"

BUILD=1
ADHOC=1
for arg in "$@"; do
  case "$arg" in
    --skip-build) BUILD=0 ;;
    --keep-signature) ADHOC=0 ;;
    *) fail "unknown option: $arg (use --skip-build and/or --keep-signature)" ;;
  esac
done
[ "$BUILD" = 1 ] && npm run package

[ -d "$APP" ] || fail "no app at $APP; run without --skip-build"
codesign --verify --deep --strict "$APP" || fail "the app's signature is invalid; rebuild it"
node scripts/third-party-notices.js || fail "could not write THIRD_PARTY_NOTICES.md"

STAGE=$(mktemp -d)
CHECK=$(mktemp -d)
trap 'rm -rf "$STAGE" "$CHECK"' EXIT INT TERM

echo "staging $NAME $VERSION"
mkdir "$STAGE/$BASE"
ditto "$APP" "$STAGE/$BASE/$NAME.app"
cp ../LICENSE "$STAGE/$BASE/LICENSE"
cp ../THIRD_PARTY_NOTICES.md "$STAGE/$BASE/THIRD_PARTY_NOTICES.md"
cp "$OUT/LICENSE" "$STAGE/$BASE/LICENSE.electron"
cp "$OUT/LICENSES.chromium.html" "$STAGE/$BASE/LICENSES.chromium.html"
if [ "$ADHOC" = 1 ]; then
  echo "signing the archived copy ad hoc"
  codesign --force --deep --sign - "$STAGE/$BASE/$NAME.app"
fi

rm -f "$TGZ" "$TGZ.sha256"
COPYFILE_DISABLE=1 tar -czf "$TGZ" -C "$STAGE" "$BASE"

echo "verifying archive"
tar -xzf "$TGZ" -C "$CHECK"
codesign --verify --deep --strict "$CHECK/$BASE/$NAME.app" || fail "the app in the archive fails signature verification"
if [ "$ADHOC" = 1 ]; then
  codesign -dv "$CHECK/$BASE/$NAME.app" 2>&1 | grep -q '^Signature=adhoc' || fail "the app in the archive is not ad hoc signed"
  codesign -dv "$CHECK/$BASE/$NAME.app" 2>&1 | grep -q '^Authority=' && fail "the app in the archive still names a signing identity"
fi

(cd dist && shasum -a 256 "$BASE.tar.gz" > "$BASE.tar.gz.sha256")
echo "built $TGZ ($(du -h "$TGZ" | cut -f1))"
echo "checksum $TGZ.sha256"
