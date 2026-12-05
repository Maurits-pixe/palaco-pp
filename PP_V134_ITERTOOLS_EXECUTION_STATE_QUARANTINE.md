# PALACO-PP v134 — Itertools Execution-State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v133 GitHub Actions run 47488363925 completed SUCCESS on exact commit `13999c5c569fa0f7eb814854e2301b509227cd20`. Both Python 3.11 and Python 3.12 synthetic recovery checks and the unsigned dual-receipt job succeeded; no release authority follows from those tests.

## New protection

v133 quarantined common built-in iterators. v134 extends the exact-type quarantine to stateful `itertools` objects:

- `count`, `cycle`, `repeat`, `chain`, `islice`, `tee`
- `accumulate`, `compress`, `dropwhile`, `takewhile`, `groupby`, `starmap`
- `product`, `permutations`, `combinations`, `combinations_with_replacement`
- `zip_longest`, `filterfalse`, `pairwise`

Most are exposed by `itertools` directly as type objects; the internal tee iterator type is captured from an empty synthetic `tee` instance. The metadata verifier compares only `type(item)` with these known types, and never invokes `next`, `iter`, predicates, operators or key functions on metadata-supplied iterators. All supported metadata depths use this quarantine.

## Seven regression tests

1. Supported exact built-in metadata still snapshots and verifies.
2. Count and cycle iterators fail closed before and after cursor advancement.
3. Nested chain, islice and repeat iterators fail closed.
4. Callback-bearing dropwhile, takewhile, filterfalse, accumulate, starmap and groupby are rejected without callback execution.
5. Combinatorial iterators, zip_longest, pairwise and compress are rejected.
6. Both tee cursors are rejected without consuming their source generator.
7. Injecting an itertools count into the first result factory probe fails closed.

## Security scope

This finite exact-type policy is not proof of arbitrary custom or native iterator state, and cannot detect modifications fully reverted between checkpoints. Unsupported Python versions need separate validation. Unsigned CI receipts are not release authorizations.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 / Python 3.12 security jobs and unsigned receipt-pair verification, followed by independent human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
