# Reproducible TLS inspection

`pqc.InspectTLS` observes a TLS handshake without sending application data. It is
not a general-purpose dialer and does not establish that a service is safe.

The CLI can select classical, hybrid or standalone PQ key exchange explicitly:

```sh
pqc tls inspect --json --group P-384 --tls-version 1.2 legacy.example:443
pqc tls inspect --json --group X25519MLKEM768 --tls-version 1.3 service.example:443
pqc tls inspect --json --group MLKEM1024 --tls-version 1.3 service.example:443
```

`tls readiness` accepts the same flags. `--group` is repeatable and replaces the
default offers; selecting one group makes the probe specific to that mechanism.
Names are `X25519`, `P-256`, `P-384`, `P-521`, `X25519MLKEM768`,
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024` and `MLKEM1024`. PQ groups require
TLS 1.3. `--tls-version` accepts `1.2` or `1.3`; omitting it retains the backend's
existing version defaults. Explicit groups conflict with explicit `--pqc=true`.
Omitting both flags preserves the existing inspection defaults. Probe selection never changes
the CLI/daemon's managed transport policy.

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
Go 1.27 supports standalone ML-KEM-1024 through the CLI, migration profiles and
the Go API's `CurvePreferences`. The optional OpenSSL observer also supports it.
`hybrid_pqc_key_exchange` is false for this standalone KEM; that field describes
hybrid construction, not the presence of PQ cryptography. Managed transport
defaults and `--tls-require-pqc` still use the existing hybrid groups.

Go 1.27 has native ML-DSA TLS and X.509 implementations, but omits ML-DSA from its
`signature_algorithms_cert` offers. Our Go 1.27.4/OpenSSL tests confirm that native
probes can authenticate an ML-DSA leaf signed by a classical CA, while OpenSSL
rejects a fully ML-DSA-signed path before presenting its certificates. The latter
is an inconclusive native probe, not proof that the endpoint lacks PQ support.
Go-to-Go fixtures separately exercise validation of fully ML-DSA-signed paths;
that result does not establish cross-library negotiation compatibility. See
[Go's signature filtering implementation](https://go.dev/src/crypto/tls/common.go)
and the [authentication observation limits](authentication-observation.md).

Use the explicitly selected OpenSSL observer for affected paths; there is no
automatic backend fallback. Native support does not expose the selected handshake
signature through Go's public connection state, so that observation remains
unknown. Neither a PQ certificate nor a standalone KEM establishes complete PQ
authentication or strict CNSA enforcement.

Tests cover classical/hybrid/standalone TLS profiles, native ML-DSA path validation,
expired/corrupt certificates, mixed paths, numeric destination pinning,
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
