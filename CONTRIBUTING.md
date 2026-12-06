# Contributing

## Setup

```sh
cd App
npm install
npm test                       # Node suite; signing and fixture tests need macOS with clang
(cd helper && go test ./...)   # Go helper
```

Requirements and the full build are in [Docs/INSTALL.md](Docs/INSTALL.md). The app reads no
environment variables at runtime; `SMOKE_OUT` only sets where `scripts/smoke.js` writes
screenshots. Configuration lives in the user's settings file (`src/settings.js`), never in source.

## How changes are made

1. **Test first.** New behavior follows Red-Green-Refactor: write a failing test, run it and see it
   fail for the expected reason, write the minimum code, refactor with tests green. Never edit,
   skip or weaken a test to make it pass.
2. **Keep the layers.** Logic goes in `App/src/` (plain Node, no `electron` import, so it is
   testable). `main.js` only wires IPC to `src/`; `renderer/` only renders. Every IPC handler goes
   through `handle()` in `main.js` and validates its arguments.
3. **Security.** No shell (`src/exec.js` takes argument arrays). No secrets in source, logs or
   test output beyond the synthetic fixtures allow-listed in `.gitleaks.toml`. New views follow the
   CSP and reuse the tokens and components in `renderer/styles.css`.
4. **Verify before claiming done.** `npm test`, `go test ./...`, the smoke run
   (`SMOKE_OUT=/tmp/x npx electron scripts/smoke.js`) for UI changes, and
   `scripts/security-scan.sh` before a release.
5. **Document.** Update `App/CHANGELOG.md` under `[Unreleased]`, and the docs in `Docs/` when
   behavior, the IPC contract or a security control changes.

## Commits

`<type>(ipa-swissknife): <short description>`, where type is one of `feat`, `fix`, `test`,
`refactor`, `security`, `docs`, `chore`. Changes are reviewed before they reach `main`.

Install the secret-scanning pre-commit hook once: `pre-commit install` (config in
`.pre-commit-config.yaml`).
