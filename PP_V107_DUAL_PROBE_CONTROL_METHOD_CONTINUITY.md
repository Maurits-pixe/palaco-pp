# PALACO-PP v107 — Dual-Probe Subtest and Lifecycle Method Continuity (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Security change

v106 revalidated the pinned `wasSuccessful()` binding for both inert factory probe results after each verdict execution, while v105 retained the identity and cleanliness of their evidence journals. v107 extends this continuity protection to **both probes' `addSubTest()`, `startTestRun()`, `stopTestRun()`, and `stop()` method bindings** after each verdict.

The factory verifier uses the original pinned subtest and run-lifecycle method snapshots supplied by the strict runner's preflight; direct helper calls can obtain their own snapshots for regression compatibility. A verdict check that replaces a callback on either result — including a callback borrowed from the other result — is rejected before proceeding to the next probe. The gate still invokes the verdict consistency method at most once per probe and returns the established fail-closed `PP_CI_RUNNER_RESULT_FACTORY_OUTPUT_INVALID / HOLD / DENY` marker on failure.

## Five regressions
1. Clean independent probes preserve all subtest and lifecycle method bindings.
2. First verdict overriding its own `addSubTest` fails.
3. First verdict overriding the other probe's `stop` fails.
4. Second verdict overriding the first probe's `startTestRun` fails.
5. Second verdict borrowing a foreign `stopTestRun` bound method fails.

## Limitations
These are in-process, checkpoint-based checks, not independent interpreter, host OS, or GitHub Actions attestation. Changes restored before a checkpoint can escape detection. A green synthetic CI outcome never grants identity registration, P.P.-number issuance, release, merge, or deployment rights.
