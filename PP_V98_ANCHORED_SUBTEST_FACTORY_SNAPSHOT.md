# PALACO-PP v98 — Anchored Subtest Factory Snapshot Lineage (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## v97 CI recovery
v97 failed one regression because its new pre-execution factory guard correctly blocked a mocked executed-result subtest callback before an older v96 test could reach the post-execution error marker. The older v96 negative test now isolates the intended post-execution gate while explicitly allowing the earlier factory probe, preserving both security checks.

## v98 change
The strict runner now passes the **originally captured and validated preflight subtest callback snapshot** into `verify_runner_result_factory_output`. Previously, the factory guard obtained a fresh snapshot after constructing its two inert result probes. Tying the probes to the original snapshot makes the lineage explicit and rejects method changes observed between those two checks. Existing direct two-argument calls remain compatible and perform an internal snapshot.

No test-result issuing, merging, deployment or granting of authority is performed.

## Five regressions
1. The legitimate explicit preflight snapshot is accepted.
2. Intermediate `TextTestResult.addSubTest` rebinding after snapshot is rejected.
3. In-place base callback code mutation after snapshot is rejected.
4. Malformed supplied preflight snapshot is rejected.
5. The strict runner passes its captured preflight snapshot to the factory verification.

## Limits
These are in-process, checkpoint-based checks; transient changes restored before a checkpoint can escape detection. They do not independently attest the interpreter, host OS, or GitHub Actions runtime. A green synthetic CI outcome does not authorize identity registration, P.P.-number issuance, release, merge, or deployment.
