# Security

## Reporting

Report a vulnerability privately through GitHub's **Report a vulnerability** button on the
repository's Security tab, not in a public issue. Include the version (`App/package.json`), the steps to reproduce, and the impact.

## Use

Acquire, decrypt, re-sign and analyze only apps you own or are authorized to test.

## Controls

Renderer isolation and a strict CSP, an IPC sender check, no shell (argument arrays only),
hostile-archive handling, a sealed App Store session, and destructive actions confirmed in the
main process.

## Security gates

There is no CI workflow. Before every release, run the mandatory gates locally:

```sh
App/scripts/security-scan.sh   # Semgrep (SAST), Gitleaks (secrets), npm audit + govulncheck (SCA)
```

IaC, container and DAST gates do not apply: there is no infrastructure code, no container image
and no network service. A failing gate is a finding: fix it or record it below with an owner and
an expiry. Never weaken the scan to pass.

## Risk register

Findings from the 2026-12-04 standards audit.

| ID | Finding | Severity | Status | Owner |
| --- | --- | --- | --- | --- |
| R1 | `helper/` is built with Go 1.26.5: govulncheck reports 17 reachable standard-library vulnerabilities (`net/http`, `crypto/tls`, `crypto/x509`, `net/url`, `encoding/xml`) on the App Store sign-in path. Fixed in Go 1.26.11. `github.com/klauspost/compress` v1.18.7 also has GO-2026-6865 (fixed in v1.20.2). | High | **Fixed 2026-12-04**: `go 1.26.11`, compress v1.20.2, helper rebuilt; govulncheck reports 0 reachable | Project owner |
| R2 | `cross-spawn` 7.0.6 (via `@electron/packager`, build time only) has a critical advisory, GHSA-m6qr-m48x-3xhh. It affects Windows only; this app is built and run on macOS. | Low in practice | **Fixed 2026-12-04**: `cross-spawn` 7.1.2; npm audit reports 0 | Project owner |
| R3 | The unfairplay binary path is set from the renderer and that binary is later run as root by `unfairplay:setup`. Mitigations: the renderer is sandboxed and isolated, IPC accepts only the app's own page, and macOS shows the exact command in its administrator prompt before it runs. | Low | Accepted by design | Project owner |
| R4 | `golang.org/x/crypto` v0.57.0 carries GO-2026-5932 (unmaintained `openpgp` package). govulncheck finds no call to it from the helper. The fix exists only as a pseudo-version. | Info | Watch: bump when `ipatool` or a tagged `x/crypto` release picks it up | Project owner |
