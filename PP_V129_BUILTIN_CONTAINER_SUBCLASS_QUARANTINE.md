# PALACO-PP v129 — Built-in Container Subclass Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v128 GitHub Actions run 47455914950 completed SUCCESS on exact commit `e155df12cd8ba545742bff40339f489c8c546872`, including both Python matrix jobs and the unsigned dual-receipt verifier.

## Threat and protection

Earlier bounded snapshots handled exact built-in container types while unknown values were retained by object identity. A subclass of a recognized container could therefore carry mutable content through the opaque branch without structural attestation.

v129 explicitly rejects subclasses of `dict`, `list`, `tuple`, `bytearray`, `set`, `frozenset`, `collections.deque`, `array.array`, `io.StringIO`, and `io.BytesIO` when encountered in controlled metadata. Exact supported built-in containers remain supported. Other previously quarantined exact types continue to be refused.

The guard uses `type(item)` and `issubclass` against built-in parent types. It does not iterate through or compare the subclass instance, reducing the risk of executing subclass-defined hooks while checking metadata. The bounded, recursive snapshot covers nested metadata.

## Seven new synthetic regression cases

1. Supported exact built-in metadata still snapshots and verifies.
2. Dict/list subclasses fail closed.
3. Tuple/bytearray subclasses fail closed at nested levels.
4. Set/frozenset subclasses fail closed.
5. Deque/array/StringIO subclasses fail closed.
6. Hostile container iteration and equality methods are not invoked by quarantine.
7. First result factory probe injecting a dict subclass fails closed.

## Known limitations

This is a finite subclass policy for specified built-in containers. It does **not** attest arbitrary opaque user-defined classes, Python interpreter compromise, native extensions, or changes made and reverted between snapshots. CI receipts are unsigned and do not provide authorization.

## Release boundary

Require exact-final-commit success of Python 3.11/3.12 synthetic tests and the unsigned receipt pair verifier, plus independent review. **GO-13 remains HOLD / DENY.** No merge, registration, P.P.-number issuance, release, publication or deployment.
