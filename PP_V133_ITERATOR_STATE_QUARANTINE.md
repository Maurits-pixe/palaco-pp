# PALACO-PP v133 — Iterator State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

v132 GitHub Actions run 47487813227 completed SUCCESS on exact commit `cfa6527c26c8e976c81f5c527d39478a2f532f05` for Python 3.11, Python 3.12 and unsigned receipt-pair verification. Successful synthetic CI does not authorize identity or P.P.-number issuance.

## New protection

The bounded factory metadata freeze rejects exact built-in iterator classes that can advance their cursor while keeping object identity unchanged. This covers iterators over list, tuple, dictionary keys/values, set, frozenset, string, bytes, bytearray, range, memoryview and deque, plus `enumerate`, `zip`, `map`, `filter`, `reversed` and callable-sentinel iterators.

The verifier precomputes the corresponding **type objects**, never the inspected iterator's contents. Its quarantine uses `type(item)` exact-type membership and never calls `iter`, `next`, adapter callbacks, string conversion or equality on metadata-supplied iterators. Nested metadata is covered. Exact supported scalar and container metadata retains previous behavior.

## Seven regression tests

1. Supported exact built-in metadata still snapshots and verifies.
2. List/tuple iterators fail closed before and after cursor advancement.
3. Dict/key/value and set/frozenset iterators fail closed when nested.
4. String/bytes/range/bytearray/memoryview iterators fail closed.
5. Adapter iterators are rejected without executing a conversion callback.
6. Deque and callable-sentinel iterators are rejected without calling a supplied producer.
7. The first result-factory probe injecting an iterator fails closed.

## Limits

This finite list of exact built-in types is **not** a universal iterator detector. Custom iterators, native extensions, host compromise and state changes restored between checkpoints remain outside its guarantee. CI artifacts remain unsigned, and no CI result is a release authorization.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic recovery checks and independent unsigned receipt pair verifier, plus independent human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
