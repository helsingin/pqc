# External review package

Status: prepared for independent review; **not externally audited**. Repository
self-tests and this agent's review do not substitute for an independent reviewer.
No reviewer has been contacted, commissioned or paid by this increment.

## Review target

Review a specific committed release candidate and its source/binary digests.
Prioritize the custom envelope (`internal/core/envelope.go`), evidence-v2 policy
binding (`evidence/`), strict decoding (`internal/strictjson`), migration input
validation (`migration/`), and the external verifier boundary (`interop/`).

## Threat model and invariants

| Boundary | Attacker capability | Required property |
| --- | --- | --- |
| Untrusted evidence JSON | Duplicate fields, unknown fields, oversized input, signature stripping, forged embedded policy | Strict decoding, bounded resources, externally pinned trust and every required signature |
| Observation input | Missing attempts, mismatched probe settings, changed trust input, stale/future time | Reject contradictions; preserve unknown outcomes; do not infer algorithm support from failures |
| Certificate parsing | Malformed DER, padding bits, wrong OID/parameter set, corrupt signatures | Exact parameter binding; reject invalid signatures; never equate primitive verification with PKIX trust |
| TLS endpoint | Different certificates across paths, downgrade, handshake failure | Explicit profiles; actual negotiated values; no silent retry or application data during probes |
| External MTC verifier | Binary replacement, dishonest output, hangs, excess output | Digest from trusted build; execute hashed copy; bounded time/output; trust limitation explicit |
| Signer/provider | Rotated key, partial signing, post-success audit error | Fail without partial evidence or automatic retries; preserve provider error semantics |
| Artifact publication | Replaced binary, unknown toolchain, changed dependency | Clean candidate build; checksums; recorded revision/modules; CI provenance attestation |

Attackers controlling an authorized observer or its signing keys can sign false
observations. The library cannot establish a trusted clock, complete network
coverage, system trust-store immutability, or truth of application criticality.
Applications own these controls, custody, recovery approvals and scheduling.

## Reproduction

Run `scripts/check-migration.sh`, the pinned CBOM schema check, ML-DSA/OpenSSL
interoperability, both pinned IETF MTC demo revisions, and the disposable browser
check described in [authentication interoperability](authentication-interop.md).
The test suite includes required dual-family signatures, downgrade rejection,
missing/stale probes, exclusive PEM trust, alternate paths, corrupted certificate
signatures and public independent fixtures. Run fuzzing for substantially longer
than the CI smoke budget during an audit.

## Review deliverables

Request independently reproduced failures with regression cases, severity and
exploit prerequisites; format/protocol composition analysis; dependency and
build-chain findings; and a signed report tied to the reviewed commit. Record
remediation and retesting separately. A published review should clearly distinguish
primitive, wire-format, TLS, browser, custody and operational claims.

## Known limitations to retain in any release statement

- Go-native probes do not expose negotiated handshake signature schemes.
- System trust-store contents are not snapshotted. PEM profiles are reproducible
  inputs; actual paths still depend on the peer and verifier implementation.
- MTC demo checks cover proofs and cosigner policy, not full X.509 validation.
- Browser tests cover the exact tested private-PKI configuration and version.
- No hardware-HSM certification, public CA operation, trusted timestamp service,
  or independent audit is supplied by these tests.
