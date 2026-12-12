# PALACO-PP v96 — Executed Subtest Callback Binding Integrity (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Security change

v95 pins the separate `unittest.TestResult.addSubTest` and `unittest.TextTestResult.addSubTest` implementations and checks their Python code and intermediate class dispatch. v96 extends the verification to the **actual executed** `TrackingTextTestResult` instance before publishing a synthetic PASS.

The new gate rejects any `addSubTest` attribute in the executed result's instance dictionary, confirms the tracking class resolves to the pinned intermediate implementation, and requires the bound method to reference that exact executed result and expected function. A mismatch fails closed with a nonzero `PP_CI_EXECUTED_SUBTEST_CALLBACK_BINDING_INVALID / HOLD / DENY` marker. The gate runs after existing event-order, count, journal, verdict, and lifecycle checks to preserve earlier negative regression markers.

## Five regressions
1. The legitimate executed-result subtest method binding is accepted.
2. An instance-local lambda override is rejected.
3. An instance-local method bound to another result is rejected.
4. An overridden tracking class method is rejected.
5. The strict runner fails closed when the executed-result subtest gate rejects.

## Scope and limits
Checks are in-process and checkpoint-based, not independent interpreter, host OS, or CI attestation. Changes restored before a checkpoint can escape detection. A green synthetic CI run does not authorize identity registration, P.P.-number issuance, release, merge, or deployment.
