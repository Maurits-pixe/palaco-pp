# PALACO-PP v97 — Dual Factory Probe Subtest Binding Integrity (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Security change

v96 checks the executed `TrackingTextTestResult.addSubTest` binding before a synthetic PASS. v97 extends that same no-instance-shadowing, pinned-method, and correct-object-binding verification to **both separate inert result objects** returned by the runner's pre-execution result factory probe. The probes must be distinct and retain a genuine `addSubTest` method bound to their own result instance; no subtest callback is invoked during this verification.

The check is part of the existing dual-result factory preflight and fails closed under `PP_CI_RUNNER_RESULT_FACTORY_OUTPUT_INVALID / HOLD / DENY` before synthetic test execution. The existing journal separation, factory freshness, and post-execution v96 guards remain intact.

## Five regressions
1. Two clean distinct probe results pass.
2. Reusing the same result object twice is rejected.
3. An instance-local subtest override on the first result is rejected.
4. A callback bound to a different result on the second probe is rejected.
5. The strict runner fails closed when the factory's subtest binding verification denies.

## Limitations
Checks are in-process and checkpoint-based, not interpreter, operating-system or CI-host attestation. Changes restored between checkpoints may evade detection. A green synthetic CI run does not authorize identity registration, P.P.-number issuance, release, merge, or deployment.
