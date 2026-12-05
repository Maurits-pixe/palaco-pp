# PALACO-PP v128 — Execution-State Runtime Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor
v127 GitHub Actions run 47454342319 completed successfully across the Python 3.11 and 3.12 security jobs and the independent unsigned receipt verification job. Passing synthetic CI does not authorize identity or P.P.-number issuance.

## New protection
The bounded metadata freeze now rejects five additional exact built-in Python runtime types:
- `types.FrameType`: live interpreter frame with mutable local/execution context.
- `types.TracebackType`: traceback chain containing frame references.
- `types.GeneratorType`: suspended or resumable generator execution.
- `types.CoroutineType`: coroutine execution and awaited state.
- `types.AsyncGeneratorType`: asynchronous generator execution state.

These objects must not fall through to the opaque identity-only snapshot branch. The check applies at all visited nested metadata levels and uses exact types without executing or resuming these objects. Ordinary unittest output streams remain unaffected.

## Six regressions
1. Exact supported built-in metadata remains valid.
2. Live frames fail closed.
3. Nested traceback objects fail closed.
4. Generators and coroutines fail closed.
5. Async generators fail closed.
6. Injecting a generator during the first result factory probe fails closed.

## Limitations
This is a finite exact-type quarantine rather than universal attestation of arbitrary custom objects, native extensions or host state. Checkpoint integrity cannot detect an attack performed and fully reverted between observations. Receipt artifacts remain unsigned.

## Release boundary
Require final exact-head Python 3.11 and 3.12 CI success, receipt-pair verification and independent review. **GO-13 remains HOLD / DENY.** No merge, registration, issuance, production deployment or publication.
