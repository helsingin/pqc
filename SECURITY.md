# Security scope and reporting

Report suspected vulnerabilities privately through the repository's GitHub
security reporting channel if available. If it is unavailable, contact the
maintainer privately before publishing exploit details. Do not include private
keys, tokens or customer evidence in public issues.

This toolkit is not a validated cryptographic module or a centralized key-custody
service. CIRCL and Go supply cryptographic primitives; custom formats and their
composition require independent review. An algorithm name or successful test is
not certification. See [architecture](docs/architecture.md).

Migration observations contain endpoint names, public certificates and local
trust information. Treat these as potentially sensitive infrastructure metadata.
Only probe authorized endpoints. The caller owns address authorization, rate
limits and network boundaries; the CLI does not implement a fleet scanner or
network access policy. Explicit dial addresses allow approved numeric destinations.

Evidence verification requires independently trusted policy and public keys.
Signed observation time is a claim, not a trusted timestamp. A valid signature
cannot establish the truth or completeness of the observation. Policy expiry,
required signatures and exact payload bytes are enforced without weaker fallback.

External MTC verifier binaries are executable code supplied by the caller. Their
expected digest must come from a trusted build, not from an untrusted evidence
package. Only the hashed bytes are executed, in a temporary directory, with a
bounded execution time and bounded captured output. The verifier is not sandboxed.
Its output attests only its documented proof-checking scope, not browser trust.

The disposable browser test modifies only its container's temporary managed CA policy.
Do not run it against a real user's home/profile. It uses no certificate-error
bypass. Its process sandbox is disabled solely inside the disposable test
container; this is not a deployment recommendation.

No independent external security audit has been completed for this increment.
The [external review package](docs/external-review.md) identifies the intended
review scope, invariants, evidence and unresolved deployment limitations.
