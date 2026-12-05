# PALACO-PP v136 — Weak Collection & Finalizer Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v135 GitHub Actions run 47489379188 completed SUCCESS on exact commit `4770f8f82f80ba88000d5640055862af143d8d6b`, including Python 3.11, Python 3.12 and the unsigned dual-receipt verification job. Passing synthetic checks does not grant authorization.

## New protection

The bounded factory metadata snapshot now rejects subclasses and exact instances of the following weak-reference lifecycle types:

- `weakref.WeakKeyDictionary` — membership may change as keys disappear.
- `weakref.WeakValueDictionary` — values may disappear without the holder identity changing.
- `weakref.WeakSet` — entries may be removed by garbage collection.
- `weakref.WeakMethod` — bound method availability depends on the receiver lifecycle.
- `weakref.finalize` — the registered finalizer's liveness and callback execution may change over time.

The guard uses `type(item)` with `issubclass` against these library classes; it does not dereference weak targets, iterate metadata-supplied collections, or invoke registered callbacks. It works for all visited depths of the bounded metadata snapshot. Existing supported exact scalar/container metadata remains unchanged.

## Seven regression tests

1. Supported exact built-in metadata still snapshots and verifies.
2. WeakKeyDictionary fails closed when nested.
3. WeakValueDictionary fails closed.
4. WeakSet and its subclass fail closed at nested depth.
5. WeakMethod fails closed with a live receiver.
6. Finalizer fails closed without invoking its callback, then is detached.
7. Injecting a weak-value dictionary during the first result factory probe fails closed.

## Security scope and limitations

The quarantine is a finite type-based control, not universal attestation of arbitrary custom weak containers or host state. In-process snapshots cannot detect all changes reverted between checkpoints. Receipt artifacts remain unsigned and do not confer release authority.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic recovery checks and independent unsigned receipt pair verification, plus independent human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
