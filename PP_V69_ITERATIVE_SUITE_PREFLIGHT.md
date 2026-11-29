# PALACO-PP v69 — Iterative Suite Structure Preflight (DRAFT)

**Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Security change
The early nested-suite integrity preflight now uses the same iterative
object-walk as the retained-suite snapshot. This eliminates the preceding
recursive traversal that could encounter a cycle before the v68 snapshot's
cycle check. Repeated nested suite identities and cyclic structures fail closed
without recursive calls.

The traversal additionally requires the internal `_tests` container of each
unexecuted `unittest.TestSuite` to be an exact list. Substituted iterables,
iterators, tuples and partially consumed suites are rejected before test
counting, test-id comparison or test execution.

## Synthetic regression coverage
1. A cyclic suite is rejected by the earliest preflight.
2. A repeated nested suite object is rejected by the earliest preflight.
3. Unexpected suite `_tests` container types are rejected.
4. Ordinary nested suites with concrete list containers remain accepted.

## Limitations
This is in-process, checkpoint-based integrity validation. It does not attest
the Python interpreter or host; transient changes restored between checks are
not ruled out. CI success does not authorize identity registration, PP-number
issuance, merge, deployment or release. Independent identity verification is
still a separate unresolved boundary.
