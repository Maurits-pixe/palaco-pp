# PALACO-PP v113 — Factory Runner–Result Configuration Binding (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Security change

v112 secured the instance attribute values and identities of both inert factory probe results across two verdict checks. v113 extends **factory output provenance**: immediately after the strict runner's two inert results are created, and again after the factory verdict checks, both must reflect the checked `unittest.TextTestRunner` configuration.

The new helper requires:
- Each factory output is exactly `TrackingTextTestResult`, and the two outputs are distinct.
- Each result's `stream` is the exact runner-owned stream object, rejecting silent output redirection.
- Each result's `descriptions` boolean matches the runner's configuration.
- Each result's `showAll` and `dots` boolean flags equal the values derived from the runner's `verbosity`: `showAll = verbosity > 1` and `dots = verbosity == 1`.

`TextTestResult` does **not** retain a standalone `verbosity` field; a pre-commit correction aligned the implementation and regression to this actual Python standard-library behavior.

Failures reject the factory before the synthetic security suite executes, using the existing `PP_CI_RUNNER_RESULT_FACTORY_OUTPUT_INVALID / HOLD / DENY` marker. The helper does not execute test cases, register identities, issue P.P. numbers or authorize deployment.

## Five regressions
1. Clean independent factory probes reflect the runner's configuration.
2. First probe substituting its output stream is denied.
3. Second probe changing its descriptions flag is denied.
4. Second probe changing the verbosity-derived `showAll` flag is denied.
5. The factory fails closed when the runner–result binding verifier rejects.

## Limits

These are in-process, checkpoint-based checks, not independent Python interpreter, host OS, CI-platform or cryptographic runtime attestation. Changes restored between checkpoints may evade detection. A green synthetic CI outcome never grants identity registration, P.P.-number issuance, release, merge, or deployment rights.
