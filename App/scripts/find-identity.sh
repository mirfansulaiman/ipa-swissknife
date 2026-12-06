#!/bin/sh
# Prints the first code-signing identity on this Mac that can sign the app, in
# order of appearance: Apple Development, Apple Distribution or Developer ID
# Application. Prints nothing when there is none. Used by sign-app.sh.
security find-identity -v -p codesigning 2>/dev/null \
  | grep -E '"(Apple Development|Apple Distribution|Developer ID Application):' \
  | head -1 \
  | sed -E 's/^[[:space:]]*[0-9]+\) [0-9A-F]+ "(.*)"$/\1/'
