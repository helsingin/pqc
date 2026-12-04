# Integrated migration workflow increment

Branch: `feat/migration-workflow`; baseline: `ff86a89`.

One increment covers all five workstreams. The toolkit produces observations,
assessments and portable evidence; applications retain scheduling, authorization,
central custody, recovery approvals and inventory graph ownership.

## Acceptance criteria

1. Bounded TLS probe matrices pin group, TLS version, endpoint and trust input;
   failed attempts are retained as inconclusive evidence. Comparisons distinguish
   configuration changes, observed changes and missing probes. CI gates are explicit.
2. Offline policy impact evaluates the same saved observations under pinned rules,
   retains original results, records evaluation time and freshness, and recommends
   actions without claiming old observations describe a current deployment.
3. Evidence CLI supports externally provisioned signer policies and offline public
   verification using evidence v2, including required ML-DSA + SLH-DSA signatures.
   Observation packages include tool/probe/trust provenance. CycloneDX CBOM export
   uses a pinned schema and validates against that schema.
4. Authentication interoperability uses real wire artifacts and explicit external
   implementation versions. Private-PKI ML-DSA and experimental MTC have separate
   tests. Existing modeled JSON profile artifacts are not described as wire certs.
   Chrome testing currently targets MTC draft -07, while latest draft is -09.
5. Automated release checks cover cross-platform build/tests, race, fuzzing,
   downgrade/failure cases, independent interoperability, provenance and dependency
   review. A threat model and scoped external-review package accompany the code.
   External review must not be described as completed without an actual reviewer.

## Delivery

- Implemented bounded probe matrices, comparisons and explicit freshness gates.
- Implemented pinned offline policy impact with original observations preserved.
- Added evidence-v2 CLI and validated CycloneDX 1.6 CBOM export.
- Verified OpenSSL ML-DSA-44/65/87 TLS and independent CIRCL certificate signatures;
  verified Chromium private-PKI ML-DSA-65 authentication and negative trust/name
  cases. Verified MTC wire proofs/cosigner rules against both pinned IETF source
  revisions; no MTC browser acceptance claimed.
- Added automated assurance/provenance workflow, checked release-candidate builds,
  security scope and a concrete external-review package. External audit remains
  unperformed, and GitHub provenance is configured rather than already generated.
- See [validation record](migration-validation.md) for exact checks and limitations.
- Implementation and local validation were prepared in an isolated worktree;
  publication history is tracked by Git.
