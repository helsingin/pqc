# Authentication observation validation

December 4, 2026; `feat/authentication-observation`, based on `b4d858f`.
This record describes local worktree checks. GitHub release artifacts and CI
provenance are supplied separately with v1.0.0; these public JSON records are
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

For v1.0.0, CI required macOS and Linux observer integration, the private-PKI browser test,
this experimental MTC browser harness, Go 1.26.11/1.27.4 test/race/vet/CGO checks,
fuzz/schema/vulnerability checks, and pinned external wire-proof tests before
building release candidates with GitHub build provenance. The optional helper
is distributed as source in the tagged repository; the eight portable release
binaries remain CGO-disabled and do not bundle OpenSSL.

## Go 1.27 migration coverage — December 5, 2026

Branch `chore/go127`, following the Go 1.27.4 baseline upgrade. This follow-up
adds explicit probe selection and preserves CIRCL, stored key/envelope formats,
the four default migration profiles and managed transport defaults.

| Check | Observed result and scope |
| --- | --- |
| Explicit CLI profiles | TLS 1.2/P-384, TLS 1.3/X25519MLKEM768 and TLS 1.3/MLKEM1024 inspected and scanned; invalid protocol/group pairs rejected before probing |
| Native Go-to-Go ML-DSA | ML-DSA-44/65/87 certificate paths verified over P-384, X25519MLKEM768 and MLKEM1024; wrong hostname, untrusted roots, expired certificates and corrupt certificate signatures retained as unverified, with no verified paths |
| Mixed Go path | ML-DSA-87 leaf with P-384 issuer classified as a mixed certificate path; handshake-signature observation remained unknown |
| Native Go 1.27.4 to OpenSSL 4.1.0, macOS arm64 | ML-DSA-87 leaf signed by P-384 issuer verified over all three groups; wrong name/root retained as unverified observations |
| Native negotiation boundary | Fully ML-DSA-signed OpenSSL paths for all three ML-DSA variants produced handshake failures over all three groups. Migration retained these as inconclusive, and required gates failed |
| Explicit OpenSSL observer | All three ML-DSA variants authenticated with standalone MLKEM1024 and hybrid X25519MLKEM768; actual handshake signatures and verified paths retained |
| Migration output | Standalone KEM carried through matrix decoding, comparisons, pinned reassessment, gates, CBOM and exact-payload signed evidence; standalone did not satisfy a hybrid gate |
| CBOM schema | Export containing classical, hybrid and standalone observations passed the pinned CycloneDX 1.6 schema; standalone MLKEM1024 is a `kem` |
| Go 1.27.4/macOS arm64 assurance | Full suite, race suite, vet, CGO-disabled suite, evidence vectors and four 10-second parser fuzz smoke runs passed |
| Portable builds | Both binaries built with CGO disabled for Linux amd64/arm64, macOS arm64 and Windows amd64; non-host targets were build-checked, not executed locally |
| govulncheck v1.10.0 | Zero reachable vulnerabilities and zero vulnerabilities in imported packages; four advisories elsewhere in required modules |

The native negotiation boundary follows Go 1.27's omission of ML-DSA from its
`signature_algorithms_cert` offer. Go-to-Go path verification and OpenSSL
negotiation are separate results. The native backend never reports an inferred
handshake signature; the OpenSSL helper remains explicitly selected where needed.
See [TLS inspection](tls-inspection.md) for user-facing limits.

The [public interoperability record](validation/2026-12-05/go127-native-auth.json)
identifies the local worktree binary and runtime versions. It records inconclusive
native outcomes separately from successful OpenSSL observations. It is an unsigned
local test record, not a released binary's provenance. Tests generated disposable
keys; no host trust settings were changed. Browser tests were not rerun for this
follow-up, and no new browser acceptance is claimed.

Reproduce the portable tests with `scripts/check-migration.sh`; the new native
certificate tests need no OpenSSL. Reproduce cross-library checks with:

```sh
mkdir -p dist
go build -trimpath -o dist/pqc ./cmd/pqc
scripts/build-tls-observer.sh dist/pqc-tls-observer
python3 scripts/test-auth-interop.py --pqc dist/pqc \
  --observer dist/pqc-tls-observer > dist/go127-auth.json
```

Current CI configuration obtains its Go version from `go.mod`, runs the extended
interoperability harness on its existing macOS and Linux observer jobs, and
validates the new standalone CBOM fixture. These follow-up checks were run locally
on macOS; GitHub CI and Linux execution have not yet been run for this increment.
