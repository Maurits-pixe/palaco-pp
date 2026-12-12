# PALACO-PP v149 — Database Resource State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor and CI boundary

The last confirmed exact-final-commit PASS before this build was v146, GitHub Actions run 47497127285 on commit `8f818d7430ea4625e174a4cffb6bfb963deff08c`. At the start of v149, v147 final run 47497489087 was CANCELLED and v148 final run 47497843318 was QUEUED. Neither may be reported as a PASS without later exact-commit confirmation. An earlier intermediate-commit result is not a substitute.

## New protection

The bounded factory metadata snapshot rejects these standard Python SQLite resource class families, including subclasses:

- `sqlite3.Connection`: mutable transaction status, connection configuration, database handle and lifecycle.
- `sqlite3.Cursor`: mutable query result position, description, iterator and associated database state.
- `sqlite3.Blob`: open incremental binary large-object handles with mutable position and content.

Detection uses `type(item)` with `issubclass`; the verifier does not call `execute`, `fetchone`, `read`, `write`, `tell`, `close`, or any instance-defined hooks on metadata-supplied values. The check applies to supported nested metadata. Exact supported scalar and container snapshots are unchanged.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still freezes and verifies.
2. SQLite connection rejected before and after a local transaction and after close.
3. SQLite cursor rejected before and after a result fetch.
4. Subclassed connection rejected without invoking custom execute/repr hooks.
5. Subclassed cursor rejected without invoking custom query/fetch hooks.
6. Incremental BLOB handle rejected without changing its read position.
7. Injected SQLite connection during first result factory probe fails closed.

Tests use only SQLite `:memory:` databases. No on-disk database, external database service, account or P.P. registry is changed.

## Security scope and limitations

This finite runtime-family quarantine is not a general database access policy and does not attest arbitrary custom database wrappers or extensions. In-process snapshots cannot reliably detect all transient state changes reverted between checkpoints. Unsigned CI receipts confer no authorization. Additional opaque identity-only fallback paths require independent review.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic recovery checks and independent unsigned receipt-pair verification, then independent human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
