# PALACO-PP v140 — Future & Task State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v139 GitHub Actions run 47491071222 completed SUCCESS on exact commit `58c95d44369c6e4abecf0114c3861ecafe28d2fc`, covering Python 3.11 and 3.12 synthetic recovery checks and the unsigned dual-receipt verification job. Passing tests is not authorization.

## New protection

The bounded factory metadata snapshot now refuses objects of the `asyncio.Future` and `concurrent.futures.Future` families, including subclasses such as `asyncio.Task`. Futures and tasks can resolve, fail or be cancelled while retaining object identity. Their callbacks and waiters also evolve independently of their identity.

The guard uses only `type(item)` with `issubclass` against those families. It does not await, poll, cancel, schedule or invoke user-supplied metadata objects. All visited nested metadata levels are covered, while existing supported exact scalar/container metadata is left unchanged.

## Seven regression tests

1. Supported exact built-in metadata still snapshots and verifies.
2. Async Future rejected before and after result completion.
3. Async Task rejected before its coroutine runs, and after completion.
4. Concurrent Future rejected before and after result completion.
5. Cancelled Concurrent Futures and a Future subclass rejected at nested depth.
6. Hostile Future subclass rejected without calling custom `done`, `result`, or `__repr__`.
7. Injecting a Concurrent Future during the first result factory probe fails closed.

## Security scope and limitations

This finite runtime-family quarantine is not a guarantee of universal arbitrary object immutability or of a trusted interpreter. It cannot detect all transient state changes reverted between checkpoints. Receipt artifacts remain unsigned and do not confer release authority.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic recovery jobs and independent unsigned receipt-pair verification, followed by human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
