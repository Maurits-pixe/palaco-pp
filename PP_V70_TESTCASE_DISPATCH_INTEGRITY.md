# PALACO-PP v70 — TestCase Dispatch and Identity Integrity (DRAFT)

**Development GO | authorization HOLD / DENY | issuance NOT_AUTHORIZED | deployment BLOCKED**

## Scope
The strict synthetic runner now snapshots three core `unittest.TestCase`
functions and their executable code objects: `run`, `__call__`, and `id`.
For every selected TestCase object, pre-execution checks require these
methods to resolve to the exact pinned core functions, rather than a
subclass or instance override. The same snapshot and loaded object bindings
are checked after execution. A mismatch returns a nonzero result with
HOLD / DENY instead of accepting test success.

## Regression tests
1. Standard inherited TestCase dispatch is accepted.
2. Instance-level `run` shadowing is rejected.
3. Subclass-level `id` override is rejected.
4. Core dispatch rebinding and in-place code-object replacement are rejected.
5. Core dispatch mutation during synthetic runner execution is rejected.

## Boundaries
This is a controlled, in-process checkpoint guard, not an independent
interpreter or OS attestation. Temporary changes that are restored between
checks cannot be excluded. Registered security test classes are expected to
inherit standard unittest dispatch; no authority is inferred from a CI PASS.
No merge, release, production deployment, independent identity verification,
or P.P.-number issuance occurs in this build phase.
