# PALACO-PP v101 — Anchored Factory Verdict Binding Integrity (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Security change

Earlier stages pin `unittest.TestResult.wasSuccessful`, its executable code, and its parameter/metadata contract, and check the executed collector's final verdict. v101 extends this integrity verification to **both distinct inert result objects** returned by the pre-execution result factory.

The strict runner passes the **originally captured verdict method snapshot** into `verify_runner_result_factory_output`. The two probes must both resolve `wasSuccessful` to the exact pinned function and bind it to their own instance; an instance-local override, foreign-object binding, or changed method/parameter contract rejects the factory before the synthetic security suite executes. No success-verdict method is called during this factory binding check. Legacy direct helper calls may provide no verdict snapshot and use an internal fallback.

The existing v98 and v100 snapshot-observer regression fixtures have been updated to forward the additional parameter, preserving their earlier test intent.

## Five regressions
1. Two clean independent verdict bindings pass.
2. Reusing the same probe result is rejected.
3. An instance-local `wasSuccessful` override on the first probe is rejected.
4. A callback bound to a different object on the second probe is rejected.
5. The runner passes its original preflight verdict snapshot to factory verification.

## Limits

These are checkpoint-based integrity checks within the same Python process, not independent interpreter, host OS, or GitHub Actions attestation. Changes restored before a checkpoint may evade detection. CI PASS is not authorization for identity registration, P.P.-number issuance, release, merge, or deployment.
