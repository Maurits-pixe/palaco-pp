# PALACO-PP v166 — Opaque Metadata Exact-Type Allowlist (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor and CI discipline

v164 final commit `2792cc1f13aa193cab99952b10ff4c0d07c30e69` passed GitHub Actions run 47782866974. When v166 began, v165 final commit `33c00819a490f281576ab6ad70e8d26881a276b7` remained PENDING; a successful earlier commit is not final-commit verification.

## Security change

v165 rejected arbitrary Python instances exposing dictionaries or slots, but an opaque object from a native/extension type may still have hidden mutable state and a stable identity. v166 therefore removes generic identity-only acceptance for arbitrary exact classes. Only the exact featureless `object` type uses the residual generic opaque fallback. Already separately audited executable metadata classes retain their existing specialized path. Exact supported scalar and container metadata continues structural snapshot verification.

This is a fail-closed change, not a proof of native immutable type safety. The executable metadata exemption is subject to independent review of its code/parameter and metadata integrity checks.

## Seven synthetic regression tests

1. Featureless `object()` retains identity verification.
2. Exact supported scalars and nested containers still verify.
3. Unapproved native opaque value rejected.
4. Unapproved native opaque value nested in metadata rejected.
5. Python-defined mutable slotted objects still rejected.
6. Existing separately audited executable metadata path maintained.
7. Factory probe injecting an unapproved native opaque value fails closed.

No production data, identity issuance or P.P. records are used by these tests.

## Release boundary

Only the completed GitHub Actions SUCCESS outcome at the **exact final v166 commit**, with Python 3.11/3.12 and independent unsigned receipt-pair verification, permits the statement v166 CI PASS. Neither unsigned receipts nor CI checks authorize production.

Maintain **GO-13 DRAFT / HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
