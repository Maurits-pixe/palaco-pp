# PALACO-PP v147 — Mock Object State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v146 GitHub Actions run 47497127285 completed SUCCESS on exact commit `8f818d7430ea4625e174a4cffb6bfb963deff08c`, including Python 3.11 and 3.12 synthetic recovery checks and independent verification of both unsigned receipts. These checks do not authorize a release.

## New protection

The bounded factory metadata snapshot now rejects objects derived from `unittest.mock.NonCallableMock`, including the mutable `Mock`, `MagicMock`, `AsyncMock`, `NonCallableMock`, `NonCallableMagicMock`, `PropertyMock`, and their subclasses.

Mocks retain mutable call/await history, child mocks, side effects, return values and descriptors while retaining object identity. These can be modified in place; identity-only snapshots are not suitable for security attestation.

The guard uses `type(item)` with `issubclass`; it does not call or await mock objects, access their child attributes, format them, or trigger descriptor side effects. Nested metadata remains subject to the same guard. Exactly supported primitive/container metadata is unaffected.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. Mock rejected both before and after call-history changes.
3. MagicMock, NonCallableMock and NonCallableMagicMock rejected at nested depth.
4. AsyncMock rejected without creating or awaiting a coroutine.
5. PropertyMock rejected without invoking its descriptor.
6. Hostile Mock subclass rejected without calling custom representation or call hooks.
7. Injected Mock during first result factory probe fails closed.

## Security scope and limitations

This finite runtime-family quarantine is not a universal proof of arbitrary custom object immutability. Other opaque identity-fallback paths require independent review, and in-process snapshots cannot reliably detect all transient state changes reverted between checkpoints. CI receipts are unsigned and do not provide authorization.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic recovery jobs and independent unsigned receipt-pair verification followed by independent human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
