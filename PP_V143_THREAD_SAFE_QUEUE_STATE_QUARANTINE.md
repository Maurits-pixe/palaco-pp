# PALACO-PP v143 — Thread-Safe Queue State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v142 GitHub Actions run 47493069448 completed SUCCESS on exact commit `a21fe1c1f3887c74bee76003a73e953c2c65913a`, including Python 3.11 and 3.12 synthetic recovery checks and independent verification of both unsigned receipts. This success does not confer release authority.

## New protection

The bounded factory metadata snapshot now rejects objects derived from `queue.Queue` and `queue.SimpleQueue`, including `queue.PriorityQueue`, `queue.LifoQueue` and user-defined subclasses. A queue can change its contents, waiting producers/consumers, and unfinished-task count without changing its Python object identity.

The guard uses `type(item)` with `issubclass` against the known queue families. During snapshot/verification it does not invoke `put`, `get`, `join`, `task_done`, `qsize`, `__repr__`, or any user-defined queue method. Supported nested metadata is covered. This guard does not change ordinary runtime queue behavior outside metadata snapshots.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. Queue fails closed before and after item insertion.
3. SimpleQueue fails closed before and after item insertion at nested depth.
4. PriorityQueue and LifoQueue fail closed before and after item insertion.
5. A hostile Queue subclass is rejected without running custom status/get/representation hooks.
6. Queue metadata rejection leaves item count and unfinished-task count unchanged.
7. Injecting SimpleQueue during the first result factory probe fails closed.

## Security scope and limitations

This finite runtime-family quarantine is not a universal concurrency verifier; opaque custom queue implementations unrelated to these classes, native extensions, host compromise and changes fully reverted between checkpoints remain outside its guarantee. CI artifacts remain unsigned and do not provide authorization.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic recovery tests and independent unsigned receipt-pair verification, followed by human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
