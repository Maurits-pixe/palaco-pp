# PALACO-PP v138 — Synchronization State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v137 GitHub Actions run 47490308406 completed SUCCESS on exact commit `8097524dd0548ce42c953db1b9fe28df8bbd8887`, including Python 3.11 and 3.12 synthetic recovery checks and unsigned receipt-pair verification. CI PASS does not authorize registration or issuance.

## New protection

The bounded factory metadata snapshot now rejects synchronization primitives whose lock state, ownership, signal state or waiter count may change without their Python object identity changing:

- `_thread.LockType` and the concrete `threading.RLock()` type;
- `threading.Event`, `threading.Condition`, `threading.Semaphore` and `threading.Barrier`, including their subclasses (e.g. `threading.BoundedSemaphore`).

Detection uses only `type(item)` with exact lock-type comparison, or `issubclass` for standard synchronization class families. No metadata-supplied object's `acquire`, `release`, `wait`, `locked`, `is_set` or similar methods are executed. This control also applies in supported nested metadata. No runtime-wide threading or unittest output behavior is modified.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. Lock rejected before and while acquired (nonblocking synthetic acquisition).
3. Reentrant lock rejected when nested.
4. Event rejected before and after signalling.
5. Condition, Semaphore and BoundedSemaphore rejected at nested depth.
6. Barrier and subclassed Event rejected without invoking wait/status hooks.
7. Injecting an Event during the first result factory probe fails closed.

## Security scope and limitations

The quarantine is finite and type-based, not a universal concurrency verifier. Custom synchronization objects unrelated to these types, native extensions, host compromise and changes fully reverted between checkpoints are outside its scope. CI receipts are unsigned and do not confer release authority.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic recovery jobs and independent unsigned receipt-pair verification, followed by human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
