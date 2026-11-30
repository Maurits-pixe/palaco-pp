# PALACO-PP v72 — Result Instance Callback Integrity (DRAFT)

**Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Change
The synthetic recovery CI runner now verifies the concrete `TrackingTextTestResult` object, not only its class. Once all previously required test-count, lifecycle, identity and success checks pass, the runner rejects any replacement of the nine tracked callback methods in the result instance dictionary, including `startTest`, `stopTest` and `addSuccess`. Each bound method must still refer to the pinned callback function from v71; the exact result class is required. On mismatch the runner returns nonzero before printing a synthetic PASS.

## Four new regression tests
1. An unmodified result instance is accepted.
2. An instance-level `addSuccess` override is rejected.
3. Instance-level `startTest` and `stopTest` overrides are rejected.
4. An untrusted result subclass is rejected.

## Limits and release boundary
This remains an in-process checkpoint guard: temporary mutations restored between checks cannot be excluded. No independent attestation of the Python interpreter, CI host or OS is performed. Successful CI demonstrates only the scoped synthetic tests; it does not confer issuance or deployment authority. No merge, production release, identity issuance or P.P.-number issuance is authorized.
