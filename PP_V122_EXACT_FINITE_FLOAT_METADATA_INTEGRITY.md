# PALACO-PP v122 — Exact Finite Float Metadata Integrity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

v121 exact-head GitHub Actions run 47374042266 completed SUCCESS on Python 3.11 and 3.12 and on the unsigned dual-receipt verification job. Passing synthetic checks does not grant authorization.

## New protection

v118–v121 preserved the structural values, dictionary order, container identity and alias topology of nested method metadata and parameter defaults. Python considers `0.0 == -0.0`, even though the float values have different sign bits. This equality check could silently accept replacement of a negative zero by a positive zero within metadata.

v122 stores the exact `float.hex()` representation for built-in Python floats at every visited position in the bounded metadata snapshot. The comparison preserves positive/negative zero, exact finite binary values, and previously enforced nested dictionary order/container identity. Nonfinite float metadata (`NaN`, `+Infinity`, `-Infinity`) is rejected fail-closed in the snapshot and verifier.

## Five regressions

1. Unchanged finite float metadata accepted.
2. Negative-to-positive zero substitution denied.
3. NaN and both infinity signs rejected.
4. Sign-of-zero mutation inside nested function annotations denied.
5. Sign-of-zero mutation inside the first factory probe denied.

## Security scope

The float checks are for exact built-in Python `float` values; subclasses and custom numeric types remain opaque identity-bound values. Bounded traversal uses a maximum depth of eight and a maximum 256 visited nodes. This is checkpoint-based in-process checking, not independent cryptographic attestation. Mutations restored between checkpoints, compromised interpreter state, native I/O and external endpoint manipulation remain outside this guarantee.

No merge, production deployment, account registration, P.P.-number issuance, release or publication. **GO-13 HOLD / DENY.** Final exact-commit CI and independent review remain required.
