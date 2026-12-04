# PALACO-PP v120 — Ordered Metadata Integrity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

v119 exact-head GitHub Actions run 47305582208 completed SUCCESS for the Python 3.11 and 3.12 regression matrix and the unsigned dual-receipt verification job. Passing CI does not authorize identity registration, P.P.-number issuance, release, merging or deployment.

## Security change

Python dictionaries preserve insertion order. The v118 bounded structural metadata verifier already checked the exact key set, value hierarchy and value identities but did **not** check dictionary order. An attacker could `pop()` and reinsert an existing key into the *same* dictionary, retaining all keys and values while changing observable iteration behavior.

v120 requires the live dictionary's exact ordered key sequence to match the original snapshot at **every nesting level**. It reuses v118's bounded recursion (maximum depth 8, maximum 256 visited nodes), the v119 positional/keyword-default parameter checks and all existing preflight/dual-factory-verdict checkpoints. Dictionaries still require exact string keys; unknown objects remain opaque and are compared by identity.

## Five regressions

1. Unchanged ordinary/nested dictionary order is accepted.
2. Reordering keys with identical key-value pairs is denied.
3. Nested function-attribute dictionary reorder is denied.
4. Nested keyword-default dictionary reorder is denied.
5. First factory probe reordering nested metadata is denied.

## Security limits

This is bounded, checkpoint-based validation within a single Python process, **not** trusted independent or signed attestation. Changes reverted between checkpoints, object internals treated as opaque, native I/O or OS-level redirections and compromised interpreter state remain out of scope. An observed CI PASS never grants production or issuance authority.

## Verification and release

Only exact-head GitHub Actions Python matrix jobs and the unsigned receipt gate establish regression status; human review remains required. Until completion: **CI UNCONFIRMED; GO-13 HOLD / DENY.** No merge, registration, P.P.-number issuance, deployment, external publication or production authorization.
