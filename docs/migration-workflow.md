# Repeatable migration observations and portable evidence

The `migration` package and CLI connect bounded TLS observations, comparisons,
pinned policy impact, deployment gates, CBOM export and detached evidence v2.
Applications continue to own target authorization, scheduling, asset criticality,
central custody and approvals. See [architecture](architecture.md).

## Capture and compare

Run these commands only against endpoints you are authorized to probe:

```sh
pqc migration plan --target service.example:443 --ca roots.pem > plan.json
pqc migration scan --total-timeout 5m plan.json > before.json
# After the deployment change, reuse the exact plan:
pqc migration scan --total-timeout 5m plan.json > after.json
pqc migration diff before.json after.json > differences.json
pqc migration gate --require-profile hybrid-768 --require-hybrid --max-age 24h after.json
```

The generated plan selects TLS 1.3 and four separate profiles: `hybrid-768`
(X25519MLKEM768), `hybrid-p256` (SecP256r1MLKEM768), `hybrid-1024`
(SecP384r1MLKEM1024), and `p384`. Each probe offers exactly one group. Edit the
JSON to select profiles, add trust inputs or set each target's `server_name`,
`dial_address` (numeric IP:port) and application-supplied `criticality`.
TLS 1.2 and classical groups can be selected explicitly for compatibility tests.
These probe profiles are distinct from the artifact profiles under `pqc profiles`.

Alternatively, repeat `--profile ID:GROUP:VERSION` to select the exact probes:

```sh
pqc migration plan --target service.example:443 --ca roots.pem \
  --profile legacy:P-384:1.2 \
  --profile hybrid:X25519MLKEM768:1.3 \
  --profile standalone:MLKEM1024:1.3 > comparison-plan.json
pqc migration scan comparison-plan.json > observations.json
```

An explicit profile list replaces the four defaults. Versions are `1.2` and
`1.3`; PQ groups require `1.3`. All existing classical and hybrid choices remain
available; see [TLS inspection](tls-inspection.md) for group names. This is a
coverage selection, not a recommendation to deploy one group over another.
Standalone ML-KEM-1024 is exported as a KEM in CBOM and cannot satisfy
`--require-hybrid`. Older plans/matrices remain readable; older binaries that do
not recognize `MLKEM1024` may reject a plan containing that new group.

Native Go 1.27 ML-DSA certificate support has negotiation limits: it omits ML-DSA
certificate-signature offers, so a fully ML-DSA-signed OpenSSL path can produce
an inconclusive handshake. Select the [OpenSSL observer](authentication-observation.md)
explicitly to inspect that path. Native observations never infer the selected
handshake signature from a certificate and cannot satisfy
`--require-pq-authentication` without that missing observation.

The `--ca` input is an **exclusive** public PEM root set, embedded as base64 in
JSON and hashed in trust provenance. It does not extend system roots. Omitting it
selects system trust, whose changing contents are not snapshotted. Each matrix
records tool/runtime/revision identity, configuration, times, resolved remote
address, presented certificates, local verified paths and individual failures.

There are at most 256 sequential connections, with a 1–60 second per-probe
limit. The CLI adds an overall deadline (default five minutes, maximum one hour).
No application requests or automatic retries occur. A scan preserves certificate
verification failures as observations and handshake failures as `inconclusive`.
An inconclusive result does not prove that the server lacks an algorithm.
`complete` means all attempts ran, not that they succeeded. Cancellation writes a
partial matrix and exits nonzero; retain it for diagnostics.

The gate requires every selected profile for **every** target and trust input.
Missing, inconclusive, stale or future-dated required observations fail; verified
certificates are required by default. Exit 3 means a failed gate, 1 means an
operation/input error, and 2 means command syntax error. Selecting several required
profiles means all, not any one. Non-required profiles can fail without failing
the gate. A passing hybrid gate establishes key exchange and local certificate
trust only; it does not establish PQ certificate authentication.

Comparison distinguishes added/removed attempts, configuration changes and
observed changes. It ignores timing jitter and ordering of alternative verified
paths. DNS, trust-store and observer changes can affect results; differences do
not establish causation. The matrix remains an observer claim even when signed.

## Reassess pinned policies

```sh
pqc migration impact --from pqc-v1 --to cnsa2-2026-v1 --max-age 24h after.json > impact.json
pqc migration impact --from pqc-v1 --to chrome-p256-ca-2027-v1 after.json > browser-impact.json
```

Both rules evaluate the same saved observations. Original assessments remain
unchanged. Output records the observation digest, evaluation time, freshness,
application criticality and concrete actions. PQ/CNSA algorithm rules and browser
CA rules have different scopes; their statuses are not interchangeable compliance
scores. Offline re-evaluation cannot establish today's deployment state. Stale
observations require rescanning before a deployment decision. An incomplete
matrix cannot assess unattempted probes.

Digests in diff, impact and CBOM refer to the matrix serialized by Go's
`encoding/json`, not the original file's whitespace. Evidence below binds the
**exact original payload bytes** instead.

## Export and sign

```sh
pqc migration cbom after.json > cbom.json
pqc keys create --store ./dev-keys --type ml-dsa-65 --id migration-lattice
pqc keys create --store ./dev-keys --type slh-dsa-sha2-192s --id migration-hash
pqc keys public --store ./dev-keys --id migration-lattice > lattice-public.json
pqc keys public --store ./dev-keys --id migration-hash > hash-public.json
pqc evidence policy --id migration-review --version 1 \
  --purpose migration-observation --context service.example \
  --not-before 2026-12-01T00:00:00Z --not-after 2027-01-01T00:00:00Z \
  --public-key lattice-public.json --public-key hash-public.json > trusted-policy.json
pqc evidence sign --store ./dev-keys --policy trusted-policy.json \
  --payload after.json > evidence.json
pqc evidence verify --policy trusted-policy.json --payload after.json \
  --public-key lattice-public.json --public-key hash-public.json evidence.json
```

Choose a policy interval appropriate to your deployment; the example dates are
not rolling defaults. Provision the verifier's policy and public keys through an
independently trusted channel. All signers are required, in policy order. The CLI
uses existing local/remote provider access; it does not take over custody.
Verification is offline and does not consult the key store or remote service.
Stripping either signature, changing payload bytes, or using an expired policy
fails. `evidence inspect` explicitly does **not** authenticate evidence.

Retain the matrix bytes, detached evidence, separately trusted policy and public
keys. Sign CBOM or impact output separately if those derived files will be
transported independently. No archive ingestion, embedded trust, trusted timestamp
or automatic provider retry is introduced. See [evidence v2](evidence-v2.md).

CBOM uses CycloneDX 1.6 cryptographic assets and service dependencies, with public
certificate/key fingerprints and observed protocols/algorithms. Failed probes
contribute no inferred algorithm support. It exports no private keys or certificate
DER. Unverified certificates remain untrusted observations. Validate with:

```sh
python3 -m venv .venv
.venv/bin/pip install jsonschema==4.23.0
.venv/bin/python scripts/check-cbom-schema.py cbom.json
```

The schema checker pins both the CycloneDX repository revision and schema digest
and rejects unpinned external references. All observation JSON decoding rejects
unknown/duplicate fields and oversized inputs. These structural checks do not
prove the observer was honest.

See [authentication observation](authentication-observation.md) for the optional
OpenSSL helper, v2 matrix compatibility and `--require-pq-authentication` gate.
