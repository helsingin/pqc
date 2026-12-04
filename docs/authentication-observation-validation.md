# Authentication observation validation

December 4, 2026; `feat/authentication-observation`, based on `b4d858f`.
This record describes local worktree checks. GitHub release artifacts and CI
provenance are supplied separately with v0.3.1; these public JSON records are
unsigned local results and are not an independent audit.

| Check | Result |
| --- | --- |
| Go 1.26.11/macOS arm64 | Full suite, race, vet and CGO-disabled suite passed |
| Go 1.27.4/macOS arm64 | Full suite passed |
| Observer core | Missing/unknown algorithm evidence, mixed/classical paths, resumed connections, invalid provenance, explicit empty roots, helper replacement, wrong digest, malformed output and timeout checks passed |
| Migration | v1 read compatibility, v2 provenance/claim validation, unknown authentication gate rejection, comparisons and pinned reassessment passed |
| OpenSSL 4.1.0/macOS arm64 | ML-DSA-44/65/87 with hybrid TLS, actual handshake signature, verified path/identity, gate/CBOM/compare/reassessment and exact-byte signed-evidence round trip passed; changed payload, wrong identity/root/digest rejected |
| OpenSSL 3.5.7/Linux amd64 | Same integrated observer harness passed in a disposable cached build container |
| Mixed authentication | Real ML-DSA-87 leaf signed by a P-384 CA classified as mixed on both OpenSSL versions |
| Chromium 156.0.8078.129/Debian 13, OpenSSL 3.5.10 | Experimental plants-05 MTC accepted with fresh test-only CA/mirror; wrong name, expired certificate, corrupt proof, missing mirror and untrusted issuer rejected |
| Browser mirror policy | Acceptance recorded `mirror policy satisfied`; missing mirror recorded `policy not satisfied`; exact fresh signer-set timestamp verified |
| Parsers/schema | Plan and matrix fuzz smoke runs passed (10 seconds each); evidence vectors and pinned CycloneDX 1.6 schema validation passed |
| Static/workflow checks | go vet, diff whitespace and actionlint v1.7.7 passed |
| govulncheck v1.10.0 | Zero reachable vulnerabilities and zero vulnerabilities in imported packages; four advisories elsewhere in required modules |

Public results: [native observer](validation/2026-12-04/openssl-observer.json),
[Linux observer](validation/2026-12-04/openssl-linux-observer.json),
[MTC browser](validation/2026-12-04/chromium-mtc.json).
Each run generates fresh keys and certificates. Local binary hashes identify
worktree builds, not the subsequently built release binaries.

The browser result uses the exact IETF source revision recorded in its JSON and
that source's older `plants-05` mode supported by this Chromium build. It does
not establish -07/-09 browser acceptance or public-Web trust. The separate
[earlier validation](migration-validation.md) covers -07/-09 wire-proof tests
and ordinary private-PKI browser authentication. Neither is silently promoted
to a stronger result. No external audit, revocation-freshness guarantee or
hardware certification is claimed.

CI requires macOS and Linux observer integration, the private-PKI browser test,
this experimental MTC browser harness, Go 1.26.11/1.27.4 test/race/vet/CGO checks,
fuzz/schema/vulnerability checks, and pinned external wire-proof tests before
building release candidates with GitHub build provenance. The optional helper
is distributed as source in the tagged repository; the eight portable release
binaries remain CGO-disabled and do not bundle OpenSSL.
