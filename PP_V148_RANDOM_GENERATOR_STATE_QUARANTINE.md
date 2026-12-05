# PALACO-PP v148 — Random Generator State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Predecessor verification boundary

The v147 final commit `dad323c3eedb803e72cad6fe3137c4fce56052d5` was confirmed as the draft branch head. Its exact-commit GitHub Actions run 47497489087 was queued at the start of v148, so v147 is **NOT YET CI-CONFIRMED**. v146 remains the most recently confirmed final-commit SUCCESS (run 47497127285). Subsequent verification may update that assessment, but no PASS is presumed.

## New protection

The bounded factory metadata snapshot now rejects instances of `random.Random` and subclasses, including `random.SystemRandom`, rather than treating those objects as opaque identity-only values.

Pseudorandom generators retain mutable PRNG state while object identity stays unchanged. Even specialized implementations such as SystemRandom can have subclass-defined mutable attributes. Their identity is not evidence that proof metadata is unchanged.

Classification uses `type(item)` and `issubclass` against `random.Random`. During verification, it never calls `random`, `seed`, `getstate`, `setstate`, `__repr__`, or any metadata-supplied generator hook. Nested metadata receives the same quarantine. No cryptographic RNG security properties are implied or modified.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. Seeded Random rejected before and after explicit PRNG state advance.
3. Nested Random rejected without changing PRNG state.
4. Subclass of Random rejected before and after attribute mutation.
5. SystemRandom rejected without requesting entropy.
6. Hostile Random subclass rejected without invoking state, random or representation hooks.
7. Injected Random during first result factory probe fails closed.

## Security scope and limitations

This finite runtime-family quarantine is not a universal proof of arbitrary custom object immutability or an independent cryptographic proof. Other opaque identity-fallback paths require audit; transient mutations fully reverted between checkpoints can remain undetected. Receipts are unsigned and do not provide authorization.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic recovery checks and independent unsigned receipt-pair verification followed by independent human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
