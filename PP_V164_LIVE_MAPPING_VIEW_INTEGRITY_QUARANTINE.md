# PALACO-PP v164 — Live Mapping View Integrity Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v163 GitHub Actions run 47782208412 completed SUCCESS on exact final commit `9477792f9ec419a236dd0bb1b52a802ba0b68840`. Both Python 3.11 and 3.12 synthetic recovery checks and independent verification of two unsigned receipts succeeded. This does not authorize identity, P.P.-number issuance, release or production.

## New protection

The bounded factory metadata snapshot now rejects objects derived from `collections.abc.MappingView` ahead of the opaque identity fallback. This includes native `dict_keys`, `dict_values`, and `dict_items` objects, and standard-library or user-derived `KeysView`, `ValuesView`, and `ItemsView` families.

These views are *live*: changing values, key membership, or the backing mapping changes their observable contents without replacing the view object. An identity-only proof of an unchanged view object does not establish that its contents remain unchanged.

The guard calls `type(item)` with `issubclass`; it does not iterate, query length, compare, hash, inspect a backing mapping, or execute any supplied view hook. Supported nested metadata receives the same quarantine. Exact supported scalar and container metadata remains accepted.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. Native dictionary keys view rejected before and after a new key is inserted.
3. Native dictionary values view rejected before and after an in-place value change.
4. Native dictionary items view rejected before and after an in-place value change.
5. Standard-library MappingView family (KeysView, ValuesView, ItemsView) rejected when nested.
6. Hostile KeysView subclass rejected without executing iterator, length or repr hooks.
7. Injected native dictionary keys view during the first result factory probe fails closed.

All tests are synthetic and in memory; no production identity, P.P. records, network activity or file content is accessed.

## CI, limits and release boundary

This protection closes the live-mapping-view case but **does not** make opaque identity fallback safe for every arbitrary object type. Further independent review of the fallback is required. Only completed exact-final-commit CI SUCCESS, including Python 3.11/3.12 checks and independent unsigned receipt-pair verification, permits a CI PASS claim. Unsigned receipts are not release authorization.

Maintain **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
