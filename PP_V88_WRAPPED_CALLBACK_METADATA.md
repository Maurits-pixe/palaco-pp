# PALACO-PP v88 — Wrapped Callback Metadata Integrity (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Root cause and recovery

The original v87 CI failed because its parameter guard assumed that every standard `unittest.TestResult` callback has an empty function attribute dictionary. Standard-library callbacks `addFailure`, `addError`, and `addUnexpectedSuccess` legitimately carry `__wrapped__` metadata. This caused the runner to refuse the baseline before other negative tests could execute.

v88 fixes the baseline contract without removing the guard. For each of the eight upstream callbacks, the snapshot now retains the function identity, code-object identity, and an optional `__wrapped__` function identity and code-object identity. The check continues to reject unknown function metadata, defaults and keyword defaults. It also rejects replacing the pre-existing wrapped function or changing that wrapped function's code.

## Four new regression tests
1. The legitimate standard-library `__wrapped__` callbacks pass.
2. Rebinding an existing `__wrapped__` reference is rejected.
3. Changing the wrapped original's executable code is rejected.
4. Adding an unrelated function attribute to a wrapped callback is rejected.

## Limitations
These are in-process, checkpoint-based checks, not independent interpreter, host or OS attestation. Changes restored between checkpoints can evade detection. A successful CI outcome does not authorize identity registration, P.P.-number issuance, release, merge or deployment. HOLD / DENY remains mandatory.
