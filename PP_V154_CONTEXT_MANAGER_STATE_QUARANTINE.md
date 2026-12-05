# PALACO-PP v154 — Context Manager State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v153 GitHub Actions run 47499406561 completed SUCCESS on exact commit `f384657d61c0ec1ea3dcf00fe9335620be4610e6`, including Python 3.11 and 3.12 synthetic recovery checks and independent verification of both unsigned receipts. Passing CI is not production authorization.

## New protection

The bounded factory metadata snapshot now rejects objects derived from these standard-library context-management families:

- `contextlib.ExitStack`: mutable LIFO callback stack and lifecycle state.
- `contextlib.AsyncExitStack`: mutable asynchronous exit callback state.
- `contextlib.redirect_stdout` and `contextlib.redirect_stderr`: mutable target state and process-wide stream redirection when entered.

A context manager can have its callback list and active state changed while its Python object identity stays unchanged. The guard uses `type(item)` with `issubclass`; the verifier does not call `__enter__`, `__exit__`, `__aenter__`, `__aexit__`, `close`, `aclose`, `__repr__`, or any user-defined instance methods. Supported nested metadata levels are covered.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. ExitStack rejected before and after registration of a callback, without running it during snapshot.
3. AsyncExitStack rejected without invoking asynchronous exit callbacks.
4. stdout redirector rejected without changing `sys.stdout`.
5. stderr redirector and subclass rejected when nested.
6. Hostile ExitStack subclass rejected without invoking lifecycle or repr hooks.
7. Injected ExitStack during the first result factory probe fails closed.

All new tests use synthetic local resources. No files are published; no account registration or P.P.-number issuance is authorized.

## CI observability

The draft workflow uses `cancel-in-progress: true`, with push and pull_request triggers. New commits may supersede earlier runs. Only a **completed SUCCESS** against the **exact final SHA**, including the three required jobs, is sufficient to state CI PASS. This phase does not alter workflow concurrency.

## Security scope and release boundary

This is a finite runtime-family quarantine, not universal attestation of arbitrary custom context managers or an uncompromised interpreter. Other opaque identity-only fallback paths remain subject to review. Receipts are unsigned and do not confer release authority. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
