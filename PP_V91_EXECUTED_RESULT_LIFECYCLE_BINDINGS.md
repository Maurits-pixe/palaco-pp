# PALACO-PP v91 — Executed Result Lifecycle Binding Integrity (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Security change
v90 checks the upstream `unittest.TestResult` class run-control functions (`startTestRun`, `stopTestRun`, `stop`). v91 additionally checks the **actual executed** `TrackingTextTestResult` instance before publishing a synthetic PASS: these functions may not be shadowed in the instance dictionary; the intermediate `TextTestResult` and final tracking subclass must resolve to the pinned base functions; and the bound methods must point back to the exact executed object and expected underlying functions.

Any anomaly is rejected with a nonzero `PP_CI_RESULT_INSTANCE_RUN_LIFECYCLE_INVALID / HOLD / DENY` marker. The check is placed after the existing event-order, count, result-verdict and journal-independence checks to preserve earlier negative regression markers.

## Five regressions
1. Clean lifecycle instance method bindings are accepted.
2. Instance-level `startTestRun` shadowing is rejected.
3. Instance-level `stopTestRun` shadowing is rejected.
4. Instance-level `stop` shadowing is rejected.
5. Unexpected intermediate `TextTestResult` method dispatch is rejected.

## Limitations
These are in-process, checkpoint-based checks and cannot independently attest the Python interpreter, host OS, CI runtime or pre-checkpoint behavior. Transient mutations restored before the check can evade detection. A synthetic CI PASS does not authorize identity registration, P.P.-number issuance, release, merge, or deployment.
