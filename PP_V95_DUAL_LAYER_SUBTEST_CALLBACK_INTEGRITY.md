# PALACO-PP v95 — Dual-Layer Subtest Callback Integrity (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## v94 root cause
The v94 CI failed because its verifier incorrectly required the intermediate `unittest.TextTestResult.addSubTest` function to be the same object as `unittest.TestResult.addSubTest`. Python's standard `TextTestResult` legitimately overrides the base callback, so the v94 preflight rejected the unmodified standard library and obstructed many unrelated negative regressions.

## v95 change
The strict runner now separately snapshots the **base** and **intermediate** `addSubTest` functions with each executable code object, checking both identities and codes after execution. It requires the final tracking subclass to dispatch to the intermediate implementation. Standard defaults and function metadata are checked for both. The intermediate `super()`-using implementation legitimately has a single `__class__` closure cell resolving to `unittest.TextTestResult`; this required closure is allowed and verified. The base method retains its no-closure requirement.

The v94 base tampering regressions remain intact and five v95 regressions check baseline acceptance, intermediate rebinding, intermediate code change, default mutation, and during-run mutation.

## Scope and limits
Checks are in-process and checkpoint-based, not interpreter or host attestation. Changes reverted between checkpoints can evade detection. PASS is not merge, deployment, identity registration or P.P.-number issuance authorization. HOLD / DENY / NOT_AUTHORIZED / BLOCKED remain mandatory.
