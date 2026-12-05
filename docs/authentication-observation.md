# Observing TLS authentication

The default Go observer remains portable and reports its negotiated key exchange
and certificate verification. It cannot observe the selected handshake signature.
The optional POSIX OpenSSL helper captures that signature on the **same fresh
connection**, alongside the negotiated group, peer certificates, locally verified
path, identity-verification result and actual remote address. It sends no
application data and does not reuse sessions.

The Go 1.27 backend supports native ML-DSA authentication, subject to a certificate
negotiation limitation: it omits ML-DSA from `signature_algorithms_cert`.
Go 1.27.4/OpenSSL interoperability tests observe a successful ML-DSA leaf with a
classical issuer, but a failed handshake for a fully ML-DSA-signed path. The scan
records that failure as inconclusive. The optional helper remains necessary for
those paths and for observing the actual handshake signature. No automatic
backend switch or absence-of-PQ inference is made. CIRCL remains in use for the
toolkit's cryptographic operations and certificate-signature interoperability checks.

## Build and run

Build with a C compiler, pkg-config and OpenSSL 3.5 or later:

```sh
scripts/build-tls-observer.sh dist/pqc-tls-observer
shasum -a 256 dist/pqc-tls-observer
pqc tls inspect --json --ca roots.pem \
  --openssl-helper /trusted/path/pqc-tls-observer \
  --openssl-sha256 TRUSTED_SHA256 \
  --signature-algorithm mldsa65 service.example:443
```

Add `--group MLKEM1024 --tls-version 1.3` to select standalone key exchange with
this observer. The existing classical and hybrid group choices remain available.
For migration plans, use `--profile standalone:MLKEM1024:1.3` alongside any other
explicit profiles. Neither selection imposes a deployment policy.

Provision the digest through a trusted build channel. The helper is trusted
executable code, not sandboxed. The caller hashes and executes a private copy;
the digest pins its executable bytes, **not its dynamically linked OpenSSL or
provider libraries**. The report records OpenSSL's runtime version. The release's
portable Go binaries do not bundle this helper; build its reviewed source for the
local OpenSSL installation. Native Windows helpers are not supported.

`--ca` is an exclusive public PEM trust bundle. Without it, OpenSSL uses its own
system trust paths, which can differ from Go and browser trust stores. Trust
failure is retained diagnostically by completing the TLS handshake; it never
sets `verified: true` and no application data is exchanged. No revocation
freshness or public-browser acceptance is inferred. Execution is bounded to
1 ms–60 s and output to 16 MiB per stream; certificates and trust inputs have
additional size/count limits. There is no automatic fallback to the Go observer.

## Migration and evidence

```sh
pqc migration plan --target service.example:443 --ca roots.pem \
  --observer openssl --helper-sha256 TRUSTED_SHA256 \
  --signature-algorithm mldsa65 > plan.json
pqc migration scan --openssl-helper /trusted/path/pqc-tls-observer \
  --openssl-sha256 TRUSTED_SHA256 plan.json > observations.json
pqc migration gate --require-profile hybrid-768 --require-hybrid \
  --require-pq-authentication observations.json
```

The runtime helper path and independently trusted digest must be supplied by the
caller; a plan cannot authorize execution by itself. Plans/matrices now use v2.
The decoder still accepts v1 Go observations, which retain unknown handshake
signature status; an old report cannot satisfy the new authentication gate.
Older v1-only consumers must upgrade before reading v2. TLS report additions are
optional JSON fields, and the Go API remains CGO-independent.

`authentication` separates handshake signature, certificate-path algorithms and
overall status: `post_quantum`, `classical`, `mixed`, `unknown` or `unverified`.
Every verified path's public keys and non-root issuer signatures count; the root's
self-signature is not a dependency, but its public key is. Unknown OIDs, absent
paths, absent observer provenance or resumed sessions cannot produce a PQ pass.
Identity failure produces `unverified`. Hybrid key exchange is assessed separately.

Existing pinned PQC/CNSA rules use the observed handshake parameter set when
available. Policy meaning is unchanged; missing evidence remains unknown. MTC
proof algorithms remain unknown to this X.509-path classifier; use the separate
experimental browser harness for its explicitly recorded scope.

Comparisons include observer identity, selected signature and authentication;
changing observer configuration makes comparisons explicitly incompatible.
Offline policy impact uses saved observations without rewriting them. CBOM links
the actual handshake algorithm and records observer/authentication properties.
The existing evidence workflow signs the exact matrix bytes, including these
fields, and verifies against separately trusted policies and public keys. A valid
signature authenticates the report's issuer and bytes, not the truth of a probe
or an independent audit. See [evidence v2](evidence-v2.md).
