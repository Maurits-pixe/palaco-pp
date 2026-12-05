# PALACO-PP v131 — Scalar Subclass Metadata Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

v130 GitHub Actions run 47486806852 completed SUCCESS on exact commit `fa2488059bf2826d989f36bb75667edff0479745` for Python 3.11, Python 3.12 and the unsigned dual-receipt verification job. Passing synthetic checks does not grant authorization.

## New protection

The bounded factory metadata snapshot now rejects subclasses of the built-in scalar types `str`, `bytes`, `int` and `float`. A subclass can retain the same displayed primitive value and object identity while carrying a mutable instance dictionary. Under the former opaque fallback, mutations to that dictionary would not be structurally attested.

The guard uses `type(item)` and `issubclass` for exact type classification and rejects matching subclasses before the opaque identity-only fallback. It does not execute user-defined conversion, comparison or hashing hooks. Exact supported scalar types (`str`, `bytes`, `int`, `float`, `bool`, `NoneType`) retain their previous handling, including rejection of nonfinite exact floats. Nested metadata receives the same quarantine.

## Seven regression cases

1. Exact built-in scalar metadata still snapshots and verifies.
2. String subclass with mutable instance state fails closed before and after mutation.
3. Nested bytes subclass fails closed.
4. Integer subclass carrying mutable state fails closed.
5. Float subclass carrying mutable state fails closed.
6. Hostile scalar comparison, string-conversion and hashing hooks are not invoked.
7. First result factory probe injecting an integer subclass fails closed.

## Limits

This is a finite type-based quarantine, not universal protection against arbitrary opaque objects or host-level compromise. In-process snapshots cannot detect a state change fully reverted between checkpoints. Receipt artifacts remain unsigned and do not authorize any release or identity issuance.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 security tests and the unsigned receipt-pair verification job, followed by independent human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
