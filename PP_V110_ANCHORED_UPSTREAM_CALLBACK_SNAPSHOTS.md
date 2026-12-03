# PALACO-PP v110 — Anchored Upstream Callback Snapshot Lineage (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Security change

v109 protected the original eight `unittest.TestResult` and eight resolved `unittest.TextTestResult` callback functions during two inert factory verdict probes, but captured their checkpoint snapshots anew during factory probing. v110 removes that independent baseline from the strict runner's execution path.

The original upstream callback snapshots captured and validated **before the result factory is called** are forwarded into `verify_runner_result_factory_output` and then into `verify_factory_probe_verdict_execution`. Each probe must continue to match that **same preflight evidence** after each verdict execution, including method identity, code objects, function parameters, metadata, and appropriate wrapped-original functions. Changes made during the result-factory invocation now cannot be re-baselined by a new upstream snapshot after factory construction.

Optional snapshot arguments retain the existing helper API for direct legacy test callers; the production strict runner always passes the original snapshots. The three earlier snapshot-observer regression fixtures have been updated to forward the newly added arguments.

## Five regressions
1. Clean original upstream snapshots are accepted.
2. Rebinding a base callback after capturing the original snapshot is rejected.
3. Rebinding a TextTestResult callback after capturing the original snapshot is rejected.
4. An invalid externally supplied base callback snapshot is denied.
5. The strict runner forwards the original upstream base and text snapshots into the factory gate.

## Limitations
These are in-process, checkpoint-based checks, not independent interpreter, host OS, GitHub Actions runner, or cryptographic runtime attestation. Changes restored between checkpoints may evade detection. A green synthetic CI outcome never grants identity registration, P.P.-number issuance, release, merge, or deployment rights.
