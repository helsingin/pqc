# Authentication interoperability

These checks distinguish a valid signature, a valid MTC proof, an authenticated
TLS connection and browser acceptance. Each result names the scope actually
verified. Existing artifact-profile JSON models are not wire certificates.

## ML-DSA private PKI

`pqc interop mldsa-signature --issuer ca.pem leaf.pem` parses actual DER/PEM
certificates and independently verifies RFC 9881 ML-DSA-44, -65 or -87 signatures
with CIRCL. It binds exact algorithm identifiers and parameter sets and rejects
corrupt signatures. **It does not perform full PKIX, hostname, revocation or
certificate-validity checking.** The caller must trust the issuer independently.
The checked-in OpenSSL-generated fixtures contain public certificates only.

```sh
go build -trimpath -o dist/pqc ./cmd/pqc
python3 scripts/test-auth-interop.py --pqc dist/pqc --openssl /path/to/openssl
```

The harness creates disposable private PKI for each ML-DSA variant, verifies
certificate signatures with pqc/CIRCL, and establishes OpenSSL client/server TLS
1.3 with X25519MLKEM768 and the matching ML-DSA handshake signature. It requires
successful trust and hostname verification. Corrupt signatures, wrong issuers,
untrusted roots, wrong hostnames and classical signature downgrade are negative
checks. OpenSSL tests itself at the TLS layer; CIRCL supplies the separate
certificate-signature implementation. Keys exist only in the temporary test tree.

For an independent TLS client, run Chromium in a disposable Linux container:

```sh
docker build -f scripts/interop/Containerfile.browser -t pqc-browser-interop .
docker run --rm --shm-size=1g -v "$PWD:/sources:ro" pqc-browser-interop --disposable-container
```

The browser test authenticates an OpenSSL endpoint with a private ML-DSA-65
root/leaf chain. The server permits only TLS 1.3, X25519MLKEM768 and `mldsa65`.
The root is provisioned through Chromium's `CACertificates` managed policy,
then removed for the untrusted-root test. Wrong-hostname and untrusted-root
checks require the corresponding browser certificate error, not merely a missing
page. No certificate-error bypass flags are used. The browser process sandbox
is disabled only inside the disposable container. Never run this script on a
user's system: it writes the container's managed CA policy.

The base image is digest-pinned; Debian packages follow repository security
updates and exact installed versions are recorded in output. The host validation
used a cached Debian trixie base override; see the validation record. Browser
results do not prove other versions, public Web PKI, or all private hierarchies
will accept the same chain. Go-native migration probes do not expose negotiated
handshake signature schemes and remain separate from this harness.

## Experimental MTC wire proofs

The new command accepts an actual MTC DER/PEM certificate and a caller-trusted
external IETF demo verifier:

```sh
pqc interop mtc-proof --draft plants-07 \
  --verifier /trusted/build/mtc-demo --verifier-sha256 TRUSTED_SHA256 \
  --ca ca.pem --cosigner-policy policy.txt certificate.pem
```

Provision the binary digest through a trusted build channel. The wrapper hashes
and executes a private copy of those bytes, limits execution to 30 seconds and
captured output to 256 KiB, and records the binary, certificate, CA and policy
digests. The external program is trusted executable code, not sandboxed. The
wrapper has no network operations; this is not a network sandbox for arbitrary
verifier code. Omitting cosigner policy uses the external demo's CA-only rules;
provide a policy when required mirror cosignatures matter.

Run the reproducible integration harness against both pinned source revisions:

```sh
GOTOOLCHAIN=go1.27.4 python3 scripts/test-mtc-interop.py --pqc dist/pqc --draft plants-07
GOTOOLCHAIN=go1.27.4 python3 scripts/test-mtc-interop.py --pqc dist/pqc --draft plants-09
```

| Source target | Pinned IETF repository commit | Demo wire mode |
| --- | --- | --- |
| PLANTS -07 | `6c5896d587c4ba19a229231a7a7d59d61b29ec14` | `plants-07` |
| PLANTS -09 | `f99228887d21c084b004465ef4c6cabbf6c4b968` | `plants-07` |

The -09 source's demo still calls its compatible mode `plants-07`; the output
records source target and actual wire mode separately. It does not invent a
`plants-09` verifier option. The harness requires an ML-DSA-44 CA plus an
ML-DSA-65 mirror and rejects missing cosignatures, corrupted inclusion proof,
missing required mirror and wrong verifier digest. This is a local proof-policy
test; its mirror choice is not a Chrome test-store eligibility claim.

The [IETF implementation](https://github.com/ietf-plants-wg/merkle-tree-certs)
performs proof/cosigner checks, **not complete X.509 validation**, TLS negotiation
or browser acceptance. Its auxiliary certificate-properties PEM block is removed
when extracting the one DER certificate for this proof-only command. Browser
verification is a separate harness with the scope below.

As of December 4, 2026, Chrome's [testing instructions](https://googlechrome.github.io/chromerootprogram/cqrp/testing/)
require -07 for new test-store CA requests, while the current
[IETF draft is -09](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09).
The Chrome path also requires its recognized CA/mirror keys, test-store enablement
and actual browser negotiation. The older `profiles/mtc` JSON model retains its
-04 contract; these new wire checks do not upgrade or validate those JSON artifacts.

## Experimental MTC browser verification

```sh
docker build -f scripts/interop/Containerfile.browser -t pqc-browser-interop:local .
GOTOOLCHAIN=go1.27.4 python3 scripts/test-mtc-browser.py
# Apple container runtime: add --runtime container
```

The harness builds the exact -09 source revision above, generates fresh ephemeral
ML-DSA-44 CA/mirror and ML-DSA-65 endpoint keys, and uses its **plants-05** wire
mode. Chromium 156.0.8078.129's BoringSSL revision
`2ea3200c3a3ec176613ab7a0b9a4ffc6db846120` implements that experimental issuer/OID
format; the -07/-09 proof tests above do not establish newer-format browser
acceptance. Future incompatible browsers cause a test failure, not a skipped pass.

A disposable profile loads a fresh test-only signer set through PKIMetadata,
with `VerifyMTCs,TestRootStore` enabled. The ordinary compiled X.509 root store
remains unchanged. CA and mirror use distinct test operator identities. Mirroring
requirements stay enabled; acceptance requires the actual NetLog event reason
`mirror policy satisfied`, not the stale-signer-set or kill-switch path. The
harness checks that the exact fresh signer-set timestamp was loaded before
accepting any trusted-case result.

The endpoint uses a reserved example.com name mapped to loopback; other DNS is
blocked by browser resolver rules. The TLS server permits only TLS 1.3,
X25519MLKEM768 and mldsa65. A returned page marker proves application access after
authentication. Wrong hostname, expiry, corrupt inclusion proof, missing mirror
and untrusted issuer must fail with the expected certificate error. Missing
mirror must also record an unsuccessful mirror-policy check. No certificate-error
bypass is enabled. Keys, profiles and full NetLogs are temporary and removed;
only public hashes, versions and relevant results are exported.

This demonstrates **configured experimental trust**, not inclusion in Google's
public/test root program, public-Web acceptance, a standard-final format,
revocation freshness, hardware certification or an external security audit.
The existing `pqc interop mtc-proof` command remains proof-only; this browser
harness does not change its API or the older `profiles/mtc` JSON model.
