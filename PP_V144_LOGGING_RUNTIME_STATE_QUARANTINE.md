# PALACO-PP v144 — Logging Runtime State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v143 GitHub Actions run 47493410657 completed SUCCESS on exact commit `ef95bac9f0094c4dd70e472b16fd3cfd33223b39` across Python 3.11 and 3.12 synthetic recovery checks and unsigned receipt-pair verification. Passing tests is not authorization.

## New protection

The bounded factory metadata snapshot now rejects objects derived from these standard logging class families:

- `logging.Logger` — mutable level, filters, handlers and propagation state.
- `logging.Handler` — mutable stream/formatter/filters, lock and emission behavior.
- `logging.Filter` — mutable name and filtering behavior.
- `logging.LogRecord` — mutable message, arguments and record metadata.
- `logging.Formatter` — mutable formatting rules and converters.

The guard uses `type(item)` with `issubclass` against these known logging classes. It does not emit a log record, invoke metadata-supplied `emit`, `filter`, `format`, or access custom instance properties. It also applies within nested metadata. Supported exact built-in scalar/container metadata remains unchanged.

## Seven regression tests

1. Supported exact built-in metadata still snapshots and verifies.
2. Logger rejected before and after a level mutation.
3. Handler subclass rejected without calling the emission hook.
4. Filter and Filter subclass rejected without invoking filtering.
5. LogRecord rejected before and after message mutation, also at nested depth.
6. Formatter and hostile Formatter subclass rejected without formatting.
7. Injecting a Logger into the first result factory probe fails closed.

## Security scope and limitations

This finite runtime-family quarantine does not prove arbitrary custom object immutability, does not secure output transports, and does not detect all transient state changes reverted between checkpoints. Existing opaque-object identity fallback paths need independent review. Receipts are unsigned and do not provide authorization.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic security checks and independent unsigned receipt-pair verification, then independent human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
