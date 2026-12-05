# PALACO-PP v146 — Process Lifecycle State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v145 GitHub Actions run 47496741459 completed SUCCESS on exact commit `cb0b280865d697d672f171cac4ecae6e1a8944dc` for Python 3.11 and 3.12 synthetic recovery checks and independent verification of two unsigned receipts. Passing CI does not authorize identity, P.P.-number issuance, release or production.

## New protection

The bounded factory metadata snapshot rejects these process object class families and their subclasses:

- `subprocess.Popen` — live process PID, return code, pipes and lifecycle may change while identity remains unchanged.
- `multiprocessing.process.BaseProcess` — process start, execution and exit state likewise change independently of object identity, including `multiprocessing.Process` and context-specific process classes.

The guard uses `type(item)` with `issubclass`; it does not call `start`, `poll`, `communicate`, `wait`, `join`, `is_alive`, or any subclass lifecycle hooks. The same guard applies at all supported nested metadata depths. Existing supported exact scalar/container metadata remains unchanged.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. An unstarted multiprocessing Process is rejected without creating a child process.
3. A hostile multiprocessing Process subclass is rejected without running lifecycle hooks.
4. A spawn-context process object is rejected without starting it.
5. An inert Popen subclass is rejected without launching a subprocess or invoking its hooks.
6. An inert Popen subclass is rejected both before and after return-code mutation.
7. Injecting an unstarted multiprocessing process during the first result factory probe fails closed.

## Security scope and limitations

The quarantine is a bounded runtime-family safeguard, not a universal proof of arbitrary custom object immutability or of an uncompromised host. Other opaque identity-fallback paths require independent review, and transient mutations fully reverted between checkpoints may not be detected. CI receipts are unsigned and do not provide authorization.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic recovery tests and independent unsigned receipt-pair verification followed by independent human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
