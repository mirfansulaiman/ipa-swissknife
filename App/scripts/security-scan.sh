#!/bin/sh
# Runs the standard's mandatory security gates locally (SAST, SCA, secrets).
# There is no CI workflow for this project, so run this before every release.
# A non-zero exit means at least one gate found something: fix it or record a
# risk acceptance in ../SECURITY.md; never edit this script to make it pass.
set -u
cd "$(dirname "$0")/../.."
status=0
gate() { name=$1; shift; echo "== $name"; "$@" || { echo "!! $name failed"; status=1; }; }
need() { command -v "$1" >/dev/null 2>&1 || { echo "!! $1 not installed"; status=1; return 1; }; }

need semgrep && gate "SAST (semgrep)" semgrep scan --error --metrics=off --quiet \
  --config p/javascript --config p/nodejs --config p/golang --config p/secrets \
  --exclude App/node_modules --exclude App/dist --exclude App/bin App
need gitleaks && gate "Secrets (gitleaks)" gitleaks dir . --no-banner --redact --config .gitleaks.toml
gate "SCA npm (npm audit)" sh -c 'cd App && npm audit --audit-level=high'
need govulncheck && gate "SCA Go (govulncheck)" sh -c 'cd App/helper && govulncheck ./...'
exit $status
