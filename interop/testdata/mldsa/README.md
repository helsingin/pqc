# Independent public certificate fixtures

Generated on 2026-12-04 by `scripts/test-auth-interop.py` using OpenSSL 4.1.0
(23 Oct 2026), then verified independently with CIRCL through pqc. These files
contain public certificates only. Temporary private keys were deleted.

Tests exercise certificate signatures, not current certificate validity or trust.
The short validity intervals deliberately do not confer lasting test trust.
Regenerate explicitly with `--keep-public-fixtures` and review fixture changes.
