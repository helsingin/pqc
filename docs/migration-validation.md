# Integrated migration increment: validation record

Date: December 4, 2026. Branch: `feat/migration-workflow`, based on `ff86a89`.
This record covers local worktree validation; it is not an independent audit or
an attestation of a published release. The GitHub workflow has been configured
and linted locally, not executed on GitHub in this increment.

## Completed local checks

| Check | Result and scope |
| --- | --- |
| Go 1.26.11, macOS arm64 | Full unit/integration suite, race suite, vet, CGO-disabled suite passed |
| Go 1.27.4, macOS arm64 | Full unit/integration suite passed |
| Go 1.26.11, Debian Linux amd64 | Full unit/integration suite passed in a disposable container using a frozen source copy |
| CLI integration | Plan, scan, gate, compare, policy impact, CBOM, required ML-DSA-65 + SLH-DSA-SHA2-192s signing and offline verification passed |
| Failure checks | Missing/stale probes, failed negotiation, contradictory trust/profile/path evidence, malformed JSON, signature stripping, payload changes and expired signer policy rejected |
| Fuzz smoke checks | Evidence decoding, plan/matrix decoding and ML-DSA certificate-signature parsing passed 10-second runs; this is a smoke budget, not exhaustive fuzzing |
| Independent encoding | Python evidence-v2 vector checker passed |
| CBOM | Real TLS fixture export passed full pinned CycloneDX 1.6 schema validation using jsonschema 4.23.0 |
| Vulnerability scan | govulncheck v1.10.0 under Go 1.26.11 reported zero reachable vulnerabilities and zero vulnerabilities in imported packages; four advisories remained elsewhere in required modules |
| Release builder | Eight CGO-disabled binaries built for linux/amd64, linux/arm64, darwin/arm64 and windows/amd64; manifest and all checksums verified |
| Workflow | YAML parsed and actionlint v1.7.7 passed |

The installed Go 1.26.4 initially had 17 reachable standard-library advisories.
At the time of this validation, the minimum module version was Go 1.26.11 and CI
also tested Go 1.27.4. This addressed the runtime findings at the scan date, not
future advisories. See `go.mod` for the current minimum Go version. See the
[Go release history](https://go.dev/doc/devel/release) and
[GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859).

The release builder was exercised in a temporary clean Git snapshot of the
working files. Its temporary commit was not added to the user's repository.
Dirty-worktree rejection also passed. Dependencies are read-only during builds,
and the source tree is checked again after all builds. These build checks do not constitute a
published release, signed provenance or execution tests on Windows/macOS targets
other than the host. `.github/workflows/assurance.yml` gates manually requested
candidate builds on all assurance jobs, then produces GitHub build provenance.
It does not publish a release or push changes.

## Authentication observations

Raw public test records are retained under [validation/2026-12-04](validation/2026-12-04/).
They are unsigned local test outputs, not independently trusted evidence. Each
run generates fresh test certificates, so certificate and binary hashes need not
match future runs. The observer binary was built from an uncommitted worktree;
its hash identifies that local binary, not a released version.

| Test | Actual observation |
| --- | --- |
| OpenSSL 4.1.0, macOS arm64 | ML-DSA-44, -65 and -87 authenticated TLS 1.3 with X25519MLKEM768; CIRCL independently verified certificate signatures; all five negative cases passed for each algorithm |
| OpenSSL 3.5.7, Debian Linux amd64 | All three ML-DSA variants passed authenticated TLS, independent CIRCL certificate verification and negative cases |
| Chromium 156.0.8078.129, Debian 13 amd64 | OpenSSL 3.5.10 endpoint with ML-DSA-65 private root/leaf chain authenticated using managed CA trust; wrong hostname and removed trust anchor rejected |
| Pinned IETF -07 source | Actual wire certificate proof and explicit CA/mirror policy passed; missing signatures, corrupt proof, missing mirror and wrong binary digest rejected |
| Pinned IETF -09 source | Same checks passed with the source's supported `plants-07` wire mode, built using Go 1.27.4 |

The browser container was built using the cached Debian trixie base
`localhost/atlas-base/runtime:trixie-amd64` with base digest prefix `a72b4433de1c`,
matching the supplied Containerfile's pinned Debian base. Debian packages were
updated at build time; exact browser/OpenSSL package versions are in the result.
The initial NSS root import failed; the final test provisions the root through
Chromium's managed `CACertificates` policy. No certificate bypass was used.

**MTC browser acceptance, full MTC PKIX validation, public Web PKI acceptance,
independent external audit and GitHub-produced provenance are not claimed.**
See [authentication interoperability](authentication-interop.md) for reproduction,
pinned revisions and the distinction between current draft source and wire mode.

## Reproduction and review

Run `scripts/check-migration.sh` from the repository root, followed by the
schema and authentication commands in the linked workflow documents. The release
builder requires a clean committed checkout and empty `dist/release` directory.
Review the [security scope](../SECURITY.md) and
[external-review package](external-review.md) before commissioning independent
review. No reviewer has been contacted by this work.
