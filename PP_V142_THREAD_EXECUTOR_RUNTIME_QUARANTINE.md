# PALACO-PP v142 — Thread & Executor Runtime Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v141 GitHub Actions run 47492757086 completed SUCCESS on exact commit `08a5961a48512c47d886298ca4c337675365eddf` across Python 3.11 and 3.12 synthetic recovery checks and unsigned receipt-pair verification. These results do not confer release authority.

## New protection

The bounded factory metadata snapshot now rejects objects derived from:

- `threading.Thread` (including `threading.Timer` and subclasses), whose lifecycle and thread state change without replacement of the object.
- `threading.local` and subclasses, whose thread-specific values may change with the same object identity.
- `concurrent.futures.Executor` and subclasses, including `ThreadPoolExecutor`, whose work queues and shutdown status may change in place.

The guard uses `type(item)` with `issubclass`; the metadata verifier does not call `start`, `join`, `submit`, `shutdown`, or user-defined instance attribute hooks. Nested metadata receives the same quarantine. Exact supported scalar and container metadata remains accepted.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. An unstarted Thread is rejected without starting it.
3. Timer and custom Thread subclasses fail closed when nested.
4. Thread-local objects and subclasses fail closed before and after instance-state changes.
5. Base Executor instances and subclasses fail closed without submitting work.
6. ThreadPoolExecutor fails closed before and after shutdown, without submitting tasks.
7. Injecting a thread-local object during the first result factory probe fails closed.

## Security scope and limitations

This finite runtime-family quarantine is not a guarantee of universal arbitrary custom object immutability or of a trusted interpreter. Other opaque identity-only fallback paths require independent review, and transient state changes reverted between checkpoints may be undetected. The CI receipts remain unsigned and cannot grant authorization.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic recovery jobs and independent unsigned receipt-pair verification, followed by human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
