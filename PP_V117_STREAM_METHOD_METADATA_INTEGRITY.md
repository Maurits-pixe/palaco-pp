# PALACO-PP v117 — Stream Method Metadata Integrity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified baseline

v116 exact-head GitHub Actions run 47304401486 completed SUCCESS for the Python 3.11 and 3.12 matrix and the two unsigned receipt verification gate jobs. That does not grant authorization or release.

## New control

v116 pinned `_WritelnDecorator.__getattr__` and `writeln` function identities, code objects and call-parameter references. v117 additionally snapshots both Python functions' attribute dictionaries, annotation mappings, `__name__`, `__qualname__`, `__module__`, and `__doc__`. The preflight rejects changes to metadata key sets, retained value identities or scalar identifying fields after each inert factory probe and the dual verdict.

The verifier uses exact dictionary types and shallow, identity-based comparisons for retained attribute values; it does not invoke arbitrary value equality hooks. Its new scope does **not** make arbitrary nested metadata mutable objects immutable.

## Five regressions

1. Authentic wrapper function metadata accepted.
2. Function attribute injection rejected.
3. Annotation map injection rejected.
4. Qualified name replacement rejected.
5. First factory probe mutating function metadata rejected.

## Security limits

This is a checkpoint-based in-process integrity check, **not** cryptographic attestation of the Python interpreter, file descriptor, host operating system, workflow platform or CI evidence provenance. Mutations of nested mutable metadata and changes reverted between checkpoints can escape these checks. A successful synthetic test matrix cannot authorize identity registration, P.P.-number issuance, release or production.

## Verification and release

Only exact-head GitHub Actions checks and separate human review can qualify the draft for further consideration. No merge, deployment, external publication or authorization; **GO-13 HOLD / DENY**.
