#!/bin/sh
# Builds bin/appstore-helper from helper/. Needs Go; the module pins ipatool's
# commit and Go fetches the toolchain it asks for.
set -eu
cd "$(dirname "$0")/.."
mkdir -p bin
(cd helper && GOFLAGS=-mod=mod go build -trimpath -o ../bin/appstore-helper .)
echo "built bin/appstore-helper"
