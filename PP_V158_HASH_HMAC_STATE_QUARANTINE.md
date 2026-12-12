# PALACO-PP v158 — Hash & HMAC State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v157 GitHub Actions run 47506617347 completed SUCCESS on exact commit `445571017fab4cf6a04f32e4bcbba820a56209f4`. Both Python 3.11 and 3.12 synthetic recovery checks and independent verification of two unsigned receipts succeeded. CI does not authorize identity, P.P.-number issuance, release or production.

## New protection

The bounded factory metadata snapshot refuses native mutable hashing objects representing SHA-1, SHA-2, SHA-3, SHAKE, MD5 and BLAKE2, plus `hmac.HMAC` and subclasses, ahead of the opaque identity fallback. A digest or MAC can receive new data with `update()` and retain the same Python object identity. Consequently identity-based verification cannot prove its content or keyed message state.

The classifier obtains the exact native hash implementation types through locally created empty standard-library constructors at module initialization and only performs `type(item)` membership checks for metadata-supplied digest instances. HMAC families are detected using `issubclass(type(item), hmac.HMAC)`. No metadata-supplied `update`, `digest`, `copy`, `hexdigest`, representation or subclass hook is executed. All nested supported metadata levels receive the same guard.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. SHA-256 rejected before and after a demonstrable streaming digest update.
3. SHA3-256 and SHAKE128 rejected without changing internal digest state during inspection.
4. BLAKE2b, BLAKE2s, SHA-512, MD5 and SHA-1 objects rejected.
5. HMAC rejected before and after a demonstrable keyed streaming update.
6. HMAC subclass rejected without invoking hostile update, digest or representation hooks.
7. Injected SHA-256 object during the first result factory probe fails closed.

Tests use only synthetic, in-memory digest values and a local test-only HMAC key. No production keys or external data are used.

## Scope, CI and release boundary

This finite runtime-family quarantine is not a universal proof of arbitrary custom digest implementations or of an uncompromised interpreter. Other opaque identity-fallback paths require independent review. This phase neither validates cryptographic signatures nor authorizes issuance. A valid exact-final-commit PASS must include Python 3.11 and 3.12 synthetic checks and independent receipt-pair verification; unsigned receipts are not release authorization.

Maintain **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
