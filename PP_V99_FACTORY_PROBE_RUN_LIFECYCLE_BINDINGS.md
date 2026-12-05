# PALACO-PP v99 — Dual Factory Probe Run-Lifecycle Binding Integrity (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Security change

Prior versions protect the executed `TrackingTextTestResult` lifecycle binding and the two inert factory probes' subtest callback bindings. v99 additionally verifies that **both distinct pre-execution result-factory objects** have genuine `startTestRun`, `stopTestRun`, and `stop` methods inherited from the pinned `unittest.TestResult` class, bound to each specific result object without instance-level shadowing or intermediate class override.

The new helper runs as part of the existing result-factory preflight, before test execution. It reuses the established v90/v91 run-lifecycle invariants, returning a fail-closed `PP_CI_RUNNER_RESULT_FACTORY_OUTPUT_INVALID / HOLD / DENY` verdict if either probe is invalid. No run-control methods are invoked by the probe verification.

## Five regressions
1. Two clean and distinct lifecycle bindings pass.
2. Reusing the same probe result object fails.
3. Shadowing `startTestRun` on the first probe fails.
4. Substituting a `stop` method bound to a different result on the second probe fails.
5. The factory verifier fails closed when the lifecycle-binding guard rejects.

## Limits
These are in-process, checkpoint-based checks, not independent interpreter, host OS, or GitHub Actions attestation. Changes restored between checkpoints can evade detection. A green synthetic CI outcome does not authorize identity registration, P.P.-number issuance, release, merge, or deployment.
