# Cryptographic assessment and transport requirements

`pqc` separates observed algorithm assessment from transport enforcement and from
certificate lifecycle readiness. Algorithm matches are not module validation,
CNSA certification, or proof that an entire system is secure.

## Assessments

```sh
pqc tls inspect --json --crypto-policy cnsa2-2026-v1 example.com:443
pqc tls readiness --crypto-policy pqc-v1 example.com:443
pqc inventory scan --store ./keys --target example.com:443 --crypto-policy cnsa2-2026-v1
pqc readiness scan --target example.com:443 --crypto-policy cnsa1-transition-2026-v1
```

`--crypto-policy` is independent of `--policy public-web-2029`, which continues to
assess certificate validity and renewal. It defaults to `pqc-v1`. Library users
can call `ResolveCryptoPolicy`, `EvaluateTLSCryptoPolicy`, `EvaluateKeyCryptoPolicy`
and `ApplyCryptoPolicy`. `TLSInspectOptions.CryptoPolicy` selects the inspection
assessment; an empty value selects `pqc-v1`.

| Policy ID | Assessment rules |
| --- | --- |
| `pqc-v1` | TLS 1.3; recognized ML-KEM or RFC 10024 hybrid key exchange; recognized ML-DSA/SLH-DSA certificate algorithms. Local supported PQ keys pass the algorithm-selection check. |
| `cnsa2-2026-v1` | Local ML-KEM-1024 or ML-DSA-87. TLS observations assessed against the October 2026 CNSA TLS draft: pure ML-KEM-1024, ML-DSA-87, AES-256-GCM and SHA-384, TLS 1.3. |
| `cnsa1-transition-2026-v1` | Classical interim TLS profile: P-384 key exchange; P-384 or RSA >=3072 certificate keys; SHA-384 certificate signatures; TLS 1.3 AES-256-GCM/SHA-384, or TLS 1.2 ECDHE-RSA/ECDHE-ECDSA AES-256-GCM/SHA-384. This is not a PQ readiness verdict. |

These IDs freeze the rules; future rule changes require new IDs. The CNSA 2.0 TLS
source is **draft-becker-cnsa2-tls-profile-06**, not a final IETF standard. The
classical policy follows the December 2026 advisory appendix's P-384 requirement;
the introductory mention of P-521 is not treated as an expansion of that table.
These are scoped assessment profiles, not exhaustive implementations of every
CNSA protocol requirement.

Each assessment includes sources, scope and `pass`, `fail` or `unknown` findings.
A known violation makes the aggregate `fail`; otherwise missing evidence makes it
`unknown`. Unknown algorithms and missing curve/modulus information are not
silently approved. An ECDSA-SHA384 certificate signature does not identify its
issuer's curve: the evaluator uses presented DER to verify the signer and assess
its actual key. Missing issuer evidence produces `unknown`.

TLS findings keep the following distinct:

- Negotiated key exchange, protocol and applicable cipher-suite requirements.
- Each presented certificate's subject public key and issuer signature.
- Certificate verification, selected handshake signature and trust-path coverage.

The inspector captures every path returned by the local certificate verifier,
including trust anchors omitted by the peer. It assesses each path's subject keys
and issuer signatures; root keys are assessed without treating root self-signatures
as trust evidence. Presented certificates remain a separate observation. Missing
or unverified paths leave trust-anchor assessment `unknown`. All captured paths
are checked conservatively by the cryptographic policy.

The default Go observer leaves the negotiated handshake signature `unknown`, even
when all visible algorithms match. The optional [OpenSSL observer](authentication-observation.md)
assesses the actual signature on a fresh handshake against the same pinned rules. A single handshake does not enumerate every
server configuration. Pure ML-KEM and PQ certificate authentication are not added
to the underlying Go TLS stack by this assessment feature.

`crypto_assessment` is attached to TLS reports and, when `ApplyCryptoPolicy` is
used, inventory key entries. Their findings and pinned policy metadata are covered
by the existing transparency checkpoint leaves. As before, top-level inventory
metadata is not independently covered by v1 checkpoint leaves. Existing reports
without these optional fields keep their encoding.

Readiness scores now include an authentication category: observed classical
certificate authentication costs 15 points; unestablished PQ authentication costs
5. An explicitly attached cryptographic policy also costs 20 points for known
mismatches or 5 for incomplete evidence. Scores remain migration heuristics, not
compliance verdicts. Local PQ key creation cannot erase a TLS authentication gap.

## Require PQ key establishment for transport

```sh
pqcd --addr 127.0.0.1:8443 --tls-cert server.pem --tls-key server-key.pem --tls-require-pqc
pqc keys list --remote https://localhost:8443 --tls-ca ca.pem --tls-require-pqc
```

Both commands also accept `PQC_TLS_REQUIRE_PQC=true`. This mode takes precedence
over `--tls-pqc=false`, requires TLS 1.3, offers only `X25519MLKEM768`,
`SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, and checks the negotiated group
before allowing application traffic. Classical-only peers fail the handshake.
The client rejects HTTP URLs and redirects to HTTP; the daemon requires TLS
certificate/key configuration. Normal certificate verification and mTLS settings
remain in force. The existing testing-only skip-verification option still means
that server identity is not verified.

Without this mode, the existing default still prefers hybrid PQC and permits
P-384 as its only classical fallback. Go ignores group ordering, so standalone
X25519 and P-256 are excluded from managed transport configurations. Peers that
only support those groups must upgrade; no weaker retry is attempted.
`--tls-pqc=false` uses only P-384. Required-PQ mode establishes a key
exchange requirement, not PQ authentication or CNSA compliance. In particular,
`SecP384r1MLKEM1024` is not the pure ML-KEM-1024 group in the CNSA TLS draft.
Inspection continues to observe legacy endpoints rather than rejecting them just
because they fail the selected assessment policy.

## Dated browser assessment and migration guidance

TLS inspection also attaches `browser_assessment` for the announced Chrome
P-256 CA restriction effective March 15, 2027. This has its own pinned rule,
`chrome-p256-ca-2027-v1`, and evaluates captured local paths, including roots.
It is independent of cryptographic policy and certificate lifecycle scoring.
A P-256 leaf is a recommendation, not a failure of the CA-specific rule.
Missing paths and mixed alternate paths remain inconclusive about compatibility.

See [December 2026 migration guidance](pqc-migration-2026.md) for CIRG's
recommendations, source distinctions, status semantics and compatibility changes.

## ML-KEM-1024 envelopes

```sh
pqc keys create --type ml-kem-1024 --id service-high --store ./keys
pqc encrypt --key service-high --store ./keys < message > message.pqc
pqc decrypt --store ./keys < message.pqc
```

ML-KEM-1024 works with managed keys, rotation, public-key export, file/age stores,
CLI and daemon encryption/decryption. It uses HKDF-SHA384 and AES-256-GCM, with
32-byte random salt and the existing key/version-bound HKDF info construction.
The KEM selects one fixed KDF; mismatched KEM/KDF labels are rejected.

Existing ML-KEM-768 envelopes retain HKDF-SHA256, their byte-level derivation and
`pqc.envelope.v1` schema. The new suite adds an explicitly labelled option; it
does not rewrite old ciphertext or change an existing key's algorithm. Older
clients reject ML-KEM-1024 envelopes. To migrate, create a new key and explicitly
re-encrypt. This custom envelope format is not a CNSA-certified protocol merely
because its primitive choices align with parts of the suite.

## Sources

- [NSA, Immediate Actions to Push Toward Post-Quantum, December 2026](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
- [CNSA TLS profile draft, revision 06](https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-tls-profile-06)
- [RFC 10024 hybrid TLS key agreement](https://www.rfc-editor.org/rfc/rfc10024.html)
- [FIPS 203, ML-KEM](https://doi.org/10.6028/NIST.FIPS.203)
