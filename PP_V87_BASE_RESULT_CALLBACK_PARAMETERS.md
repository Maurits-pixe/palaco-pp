# PALACO-PP v87 — Base TestResult Callback Parameter Integrity (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Security change
v83-v84 pin eight base `unittest.TestResult` callbacks and their Python code objects. v87 additionally requires those callbacks to retain no positional defaults (`__defaults__`), no keyword defaults (`__kwdefaults__`), and no injected function metadata (`__dict__`). This catches a class of persistent modifications that can leave function and executable-code identities unchanged.

The strict synthetic CI runner validates the parameters before and after suite execution, returning a nonzero fail-closed HOLD / DENY verdict for deviations. The corresponding `TextTestResult` intermediate class checks from v85-v86 remain in effect.

## Five regressions
1. Clean standard callback parameters are accepted.
2. Added positional defaults are rejected.
3. Added keyword defaults are rejected.
4. Injected function metadata is rejected.
5. A callback default changed during the runner is rejected with a specific failure marker.

## Limits
These are in-process, checkpoint-based checks of specified methods, not an independent interpreter or CI-host attestation. Transient changes restored before verification may evade detection. Passing CI does not authorize identity registration, P.P.-number issuance, release, merge, or deployment.
