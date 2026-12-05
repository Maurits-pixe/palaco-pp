# PALACO-PP v94 — Subtest Result Callback Integrity (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Security change

Prior versions protect the standard `unittest.TestResult` lifecycle and result callbacks, test verdict, runner callbacks, and executed-result journals. v94 additionally pins the upstream `unittest.TestResult.addSubTest` function, including its Python code identity, and verifies that `TextTestResult` and `TrackingTextTestResult` resolve to that exact function. It rejects positional defaults, keyword defaults, closures, and unexpected function metadata. Checks run before and after the synthetic security suite. Deviations fail closed with `PP_CI_SUBTEST_CALLBACK_INVALID` or `PP_CI_SUBTEST_CALLBACK_CHANGED` and HOLD / DENY.

## Five regressions
1. The unmodified standard-library subtest callback passes.
2. Class-level callback rebinding is rejected.
3. In-place function code replacement is rejected.
4. Adding defaults to the callback is rejected.
5. A callback change during suite execution results in nonzero fail-closed HOLD / DENY.

## Limits

These are checkpoint-based, in-process integrity checks. They do not independently attest the Python interpreter, operating system, CI host, or changes reverted before a checkpoint. A green synthetic CI run does not authorize identity registration, P.P.-number issuance, release, merge, or deployment.
