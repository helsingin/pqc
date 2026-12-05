# Reproducible TLS inspection

`pqc.InspectTLS` observes a TLS handshake without sending application data. It is
not a general-purpose dialer and does not establish that a service is safe.

Options now include explicit `CurvePreferences`, `MinVersion`/`MaxVersion`,
`NextProtos`, and `DialAddress`. A dial override must be numeric IP:port; SNI and
certificate hostname verification still use `ServerName` or the original target.
Callers can resolve and approve an address before connecting, without a second
DNS lookup. Destination authorization, rate limits and DNS policy belong to the
calling application.

Explicit groups and the legacy `PQC` convenience flag cannot be combined. The
convenience flag offers the supported hybrids with P-384 as its only classical
fallback. Go ignores group ordering; standalone X25519/P-256 require explicit
legacy probes or Go defaults. To test
a particular group, supply only that group and constrain the TLS version. A
failed handshake is inconclusive about the cause, not proof the server lacks
an algorithm. Empty groups use Go's defaults and are not an explicit profile.

Reports retain the connected remote address, explicit offered groups, version
bounds, ALPN and the presented public certificates, including DER, certificate and public-key fingerprints, serial numbers, algorithm OIDs
and recognised key parameters. Certificate trust is evaluated on that same
connection; a trust failure no longer triggers a second handshake against a
potentially different frontend. Such results have `Verified=false` and an
explicit verification error. No application data is sent on an untrusted session.
TLS handshake signature checks are still performed by Go's TLS implementation.

`verified_chains` retains every path returned by the local verifier, leaf first
and trust anchor last, with the same public certificate metadata and DER. Roots
need not have been sent by the server. `certificates`, `certificate_count` and
`certificate_chain_bytes` still describe only the presented chain, preserving
wire-size measurements. Failed or skipped verification produces no verified
paths. These paths reflect the configured local trust store, not a browser's
root program. Path evidence and browser findings are bound by inventory
transparency checkpoints along with the rest of each TLS report.

Key exchange, certificate public-key algorithm and certificate issuer-signature
algorithm are distinct. Go's public connection state does not expose the selected
handshake signature scheme; do not substitute the certificate signature for it.
Go 1.27 supports native ML-DSA certificate authentication and standalone
ML-KEM-1024 key exchange. Go API callers can explicitly select `tls.MLKEM1024`
through `CurvePreferences`. The CLI migration profiles and OpenSSL helper group
mapping have not yet been extended to expose that standalone group. Managed
transport defaults and `--tls-require-pqc` still use the existing hybrid groups.
Native ML-DSA support does not expose the selected handshake signature through
Go's public connection state, so that observation remains unknown without the
OpenSSL helper. The toolchain upgrade does not establish strict CNSA enforcement.

Tests cover classical/hybrid TLS 1.3 profiles, numeric destination pinning,
hostname validation, single-connection trust failure, public certificate evidence,
rejection without silent group fallback, invalid options and cancellation.

Inspection now attaches a versioned `crypto_assessment` (default `pqc-v1`).
`TLSInspectOptions.CryptoPolicy` selects another pinned policy. It assesses the
observed connection without imposing that policy on the handshake. Certificate
keys, issuer signatures, verified-path keys (including anchors), and the
unobserved handshake signature have separate findings; hybrid key exchange does
not imply PQ authentication. `browser_assessment` separately applies the dated
Chrome P-256 CA rule to these paths. It is included in JSON and TLS text output.
See [December 2026 guidance](pqc-migration-2026.md) for interpretation and limits.
See [cryptographic policies](cryptographic-policies.md) for rule versions and
transport enforcement in the CLI and daemon.

See [authentication observation](authentication-observation.md) for the optional
OpenSSL helper, v2 matrix compatibility and `--require-pq-authentication` gate.
