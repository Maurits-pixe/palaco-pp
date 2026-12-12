# PALACO-PP v75 — Runner Instance Method Shadow Guard (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Security change
The strict synthetic CI runner now checks the concrete `unittest.TextTestRunner` instance before and after executing test suites. The instance dictionary must not override either the `run` method or the `_makeResult` factory. Such overrides bypass the runner's class-level execution and result-construction behavior without changing the class or the v74 configuration settings. Deviations produce a nonzero fail-closed result.

## Regressions
1. An unchanged runner instance is accepted.
2. An instance-level `run` override is rejected.
3. An instance-level `_makeResult` override is rejected.
4. An override injected during runner execution is rejected.

## Security limits
The check is intentionally limited to shadowing on the concrete instance. It does not independently attest Python or its OS/CI runtime, detect all class-level tampering, or exclude transient mutation restored between checkpoints. The v74 runner configuration guard, prior suite/result checks and non-authorizing CI receipts remain in force. CI PASS never authorizes identity issuance, P.P.-number issuance, merge or deployment. HOLD / DENY remains mandatory.
