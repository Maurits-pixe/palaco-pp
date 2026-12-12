# PALACO-PP v124 — Unordered Collection Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

v123 exact-head GitHub Actions run 47376773804 completed SUCCESS for the Python 3.11 and 3.12 synthetic recovery checks and the unsigned dual-receipt verification job. Passing synthetic checks does not grant authorization.

## New protection

Through v123 the bounded metadata snapshot classified built-in `set` and `frozenset` as opaque objects. This treated a mutable `set` as unchanged as long as its reference remained unchanged, even if its members changed; it also lacked a deterministic proof contract for `frozenset` contents.

v124 rejects both built-in unordered collection types at **any depth** during the preflight metadata snapshot. The rejection does not iterate, compare or invoke hash methods on the elements. Existing bounded traversal, exact dict order, float representation, bytearray content/identity and stream wrapper checks remain active.

## Five regressions

1. Supported ordered nested metadata accepted.
2. Mutable set refused.
3. Frozenset refused.
4. Nested sets/frozensets refused.
5. First inert factory probe injecting a set refused.

## Limitations

This closes the stated built-in unordered collection blind spot, **not** arbitrary opaque mutable or custom collection types. The in-process verifier remains checkpoint-based; a mutation restored between checks, compromised interpreter, native I/O changes or external endpoint changes are not independently detected. The tests do not provide cryptographic attestation, identity registration authority or production approval.

## Release gate

Require exact-final-commit CI PASS across Python 3.11, Python 3.12 and unsigned receipt checks, plus independent review. **GO-13 HOLD / DENY** remains fixed regardless of CI. No merge, registration, P.P.-number issuance, release, deployment or publication.
