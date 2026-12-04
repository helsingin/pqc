# December 2026 PQC migration guidance

This guidance records public information reviewed on **December 4, 2026**.
The toolkit keeps migration recommendations, observed algorithm assessments,
and dated browser rules separate. None is a claim that a particular algorithm
has been practically broken.

## What the public findings establish

[CIRG's November 30 assessment](https://cirg.org/statements/1/) says Anthropic's
published quantum lattice attack is far more expensive than prior attacks at
current ML-KEM and ML-DSA parameter sizes. Its asymptotic improvement is not a
practical compromise of those standards. CIRG recommends continuing migration,
using the highest security level an application can support, designing for
algorithm replacement, and developing alternatives with diverse mathematical
foundations. It also encourages hybrids across such foundations.

The [December 2 ONCD/NSA/CISA statement](https://www.whitehouse.gov/wp-content/uploads/2026/12/Encryption-Statement.pdf)
separately acknowledges discoveries affecting deployed cryptography without
publishing the affected algorithms or attack details. Its assessment does not
identify an immediate widespread threat. These undisclosed discoveries must not
be treated as equivalent to the published lattice result.

[Mozilla's December 3 guidance](https://blog.mozilla.org/en/mozilla/post-quantum-transition/)
continues to prefer X25519MLKEM768 and promotes P-384 when hybrid key exchange is
unavailable. Mozilla describes its concern about classical cryptanalysis while
acknowledging it has not received the underlying discovery details. This is not
public proof of a specific RSA or curve break.

## Applying this guidance

- Use ML-KEM-1024 and ML-DSA-87 where performance, protocol support and peer
  compatibility permit. Benchmark the actual workload before changing defaults.
  Existing ML-KEM-768 data remains supported; migration requires new keys and
  explicit re-encryption, not relabeling ciphertext.
- Retain the supported ML-KEM hybrids. A classical component's risk does not by
  itself establish a break of the combined standardized key exchange.
- Consider the supported hash-based SLH-DSA signature options when signature
  size and throughput permit. ML-KEM and ML-DSA both use module lattices;
  switching between them is not mathematical diversity. SLH-DSA is a signature
  option, not a replacement KEM. Do not invent a new combiner or protocol.
- Keep algorithm identifiers, versioned policies and key rotation explicit.
  Local key support does not demonstrate deployment or PQ authentication.
- Inventory verified certificate paths, including roots, alongside key exchange.
  Plan certificate renewal and CA migration independently of encryption changes.

## Chrome P-256 CA assessment

[Chrome's December 3 announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
sets **March 15, 2027** as the intended date to stop trusting chains using
ECDSA P-256 CA keys. It separately recommends migrating P-256 server keys and
using hybrid ML-KEM key agreement. The CA restriction and leaf recommendation
have different scopes.

Every new TLS inspection attaches `browser_assessment` using the pinned rule
`chrome-p256-ca-2027-v1`, independently of `--crypto-policy` and the certificate
lifecycle `--policy public-web-2029`:

```sh
pqc tls inspect --json example.com:443
pqc tls readiness example.com:443
pqc inventory scan --target example.com:443
```

The report contains the source, effective date, evaluation time, whether the
deadline has been reached, and per-path findings. The calendar deadline is
represented as midnight UTC. Before that instant affected CA keys produce
warnings; from that instant they produce errors. The rule status is `fail` in
both cases because it measures readiness for that rule, not current rejection.
Inspection still returns a report rather than rejecting a policy mismatch.

| Status | Meaning for this specific rule |
| --- | --- |
| `pass` | Every captured verified path has known CA key types outside the P-256 restriction. |
| `fail` | Every captured verified path contains a P-256 CA key. |
| `unknown` | Paths disagree, evidence is incomplete, or verification failed/was skipped. |

A P-256 server leaf produces a migration recommendation without failing this
CA-key rule. A directly trusted non-CA server certificate alone does not provide
public CA-path evidence. P-256 roots are checked even if the server omitted them.
Unknown curves are not treated as compatible.

These results describe paths returned by the **local** verifier. The verification
mode records system or custom roots. Neither reproduces Chrome's root store,
path selection, Certificate Transparency, revocation or all other trust rules.
A clean alternate path does not prove Chrome will use it; mixed results remain
unknown. Passing this one rule does not establish Chrome trust, PQ readiness,
or CNSA compliance. Inventory/readiness JSON retains this assessment per target;
it does not alter the PQ readiness score or the 47-day certificate verdict.

## Classical fallback compatibility

Go 1.26 ignores ordering in `tls.Config.CurvePreferences`. Reordering a list cannot
prefer P-384 over X25519 or P-256. The CLI client, daemon and inspector's `PQC`
convenience profile therefore offer all three supported hybrids plus **P-384 as
the only classical fallback**. `--tls-pqc=false` on the CLI/daemon permits only
P-384; `--tls-require-pqc` still allows only hybrids.

Peers limited to standalone X25519 or P-256 key exchange will no longer connect
under these managed configurations. There is no automatic weaker retry.
Certificate key types are unchanged: this key-exchange restriction does not
reject an otherwise trusted P-256 server certificate.

For diagnostic inspection of older endpoints, library callers can set
`PQC: false` with explicit `CurvePreferences` (for example `tls.X25519` or
`tls.CurveP256`). The inspector's `--pqc=false` leaves groups at Go defaults;
it does not disable PQC or enforce the managed P-384 fallback. Explicit probes
observe legacy configurations without changing operational transport policy.
