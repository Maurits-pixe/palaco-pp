# PALACO-PP v156 — Decimal Context State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v155 GitHub Actions run 47505657946 completed SUCCESS on exact commit `f6c06be3d2cd721be37778aab1bb5c056f76a3d2`, including Python 3.11 and 3.12 synthetic recovery checks and independent verification of both unsigned receipts. Passing CI does not authorize identity, P.P.-number issuance, release or production.

## New protection

The bounded factory metadata snapshot rejects instances of `decimal.Context` and subclasses before the opaque identity fallback. A Decimal arithmetic context has mutable precision (`prec`), rounding mode (`rounding`), trap configuration (`traps`) and accumulated signal flags (`flags`); these can change in place without replacing its object identity.

The guard uses `type(item)` with `issubclass`; the verifier does not perform arithmetic, inspect signal maps, invoke `create_decimal`, use `repr`, or access any metadata-supplied context instance attributes. Nested metadata receives the same quarantine. Exact supported scalar and container metadata is unaffected.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. Context rejected before and after a precision change.
3. Nested Context rejected before and after a rounding-mode change.
4. Context rejected before and after trap configuration mutation.
5. Context rejected before and after signal-flag mutation.
6. Hostile Context subclass rejected without invoking arithmetic or repr hooks.
7. Injected Context during the first result factory probe fails closed.

All new tests use synthetic in-memory Decimal contexts. Global decimal context and application financial calculations are not changed.

## Scope, CI and release boundary

This finite runtime-family quarantine is not universal proof of arbitrary custom object immutability or of an uncompromised interpreter. Other opaque identity-only fallback paths require independent review. An exact-final-commit PASS must include Python 3.11 and 3.12 synthetic security checks and independent receipt-pair verification; unsigned receipts are not authorization.

Maintain **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
