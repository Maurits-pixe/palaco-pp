# PALACO-PP v100 — Anchored Factory Run-Lifecycle Snapshot (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Security change

v99 added `startTestRun`, `stopTestRun`, and `stop` instance-binding verification to both inert factory probe results. v100 ties that verification to the **original lifecycle snapshot captured and validated at the strict runner's initial preflight** rather than taking an independent snapshot after the probe objects are created.

The `verify_runner_result_factory_output` API now accepts that original snapshot as an optional fourth argument. The strict runner always supplies it; direct legacy calls may still use the existing internal snapshot fallback. If any base method or code object changes between original preflight and factory verification, the anchored verification fails closed with `PP_CI_RUNNER_RESULT_FACTORY_OUTPUT_INVALID / HOLD / DENY`.

An earlier v98 observer regression is updated to accept and forward the new parameter, preserving its test of the original subtest snapshot handoff.

## Five regressions
1. The legitimate original lifecycle snapshot is accepted.
2. Base run-control method rebinding after snapshot is rejected.
3. In-place method code replacement after snapshot is rejected.
4. An invalid supplied lifecycle snapshot fails closed.
5. The strict runner forwards the original lifecycle snapshot to the factory verification.

## Limitations
These are in-process, checkpoint-based checks, not independent interpreter, host OS, or GitHub Actions attestation. Changes restored between checkpoints can evade detection. A green synthetic CI result does not authorize identity registration, P.P.-number issuance, release, merge, or deployment.
