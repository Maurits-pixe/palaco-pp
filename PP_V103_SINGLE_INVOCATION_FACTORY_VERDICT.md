# PALACO-PP v103 — Single-Invocation Factory Verdict and Journal Recheck (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## v102 CI diagnosis and test isolation

The v102 GitHub Actions matrix failed one existing v93 regression: the new factory verdict check correctly rejected a mocked verdict-consistency failure **before** the test reached the intended post-execution v93 marker. The regression fixture now explicitly bypasses only the earlier factory verdict gate to exercise and verify the later fail-closed behavior; the production gate remains enabled.

## v103 security change

The v102 factory helper unnecessarily invoked `wasSuccessful()` twice on each inert result: once through `verify_executed_result_verdict_consistency` and again directly. v103 removes the duplicate invocation: on both distinct result probes, it checks that the `errors`, `failures`, and `unexpectedSuccesses` journals are exact empty lists, runs the pinned verdict-consistency verifier **once** per result, and checks those journals again immediately afterwards. Failures short-circuit before the second probe or later test execution.

The existing anchored verdict function and binding snapshots remain mandatory. A failed factory check returns the pre-existing nonzero `PP_CI_RUNNER_RESULT_FACTORY_OUTPUT_INVALID / HOLD / DENY` marker.

## Five regressions
1. Clean independent probes invoke the consistency verifier exactly once per object.
2. A pre-existing failure in the first probe blocks verdict invocation.
3. An error in the second probe blocks its verdict invocation after the clean first probe.
4. A first-probe failed verdict short-circuits the second probe.
5. A dirty error journal created during the verdict check is denied.

## Limitations
These are in-process, checkpoint-based checks, not independent interpreter, host OS, or GitHub Actions attestation. Changes restored between checkpoints can evade detection. A green synthetic CI outcome does not authorize identity registration, P.P.-number issuance, release, merge, or deployment.
