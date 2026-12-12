# PALACO-PP v132 — Callable State & Context Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

v131 GitHub Actions run 47487394383 completed SUCCESS on exact commit `5236908ac1995933d6342074783d5401f8dd3e8b` for the Python 3.11 and 3.12 synthetic recovery checks and unsigned dual-receipt verification job. Passing synthetic checks does not grant authorization.

## New protection

The bounded factory metadata snapshot now refuses objects of the following classes and their subclasses:

- `functools.partial` — `keywords`, target function and its bound state may change without replacing the partial instance.
- `functools.partialmethod` — descriptors may retain mutable arguments and keyword dictionaries.
- `contextvars.Context` — execution-local bindings change independently of the context object's identity.
- `contextvars.ContextVar` — effective values depend on the execution context and may vary.
- `contextvars.Token` — token validity and associated context state are not attested by retaining the object identity.

The guard uses `type(item)` with `issubclass` against these built-in classes, does not invoke wrapped callables or context-state operations, and applies at any supported nesting depth. Previously supported exact built-in scalar/container metadata remains unchanged.

## Seven regression cases

1. Supported exact built-in metadata remains accepted.
2. Partial functions fail closed before and after keyword mutation.
3. Subclasses of `functools.partial` fail closed when nested.
4. `functools.partialmethod` fails closed.
5. Context and ContextVar instances fail closed.
6. Live ContextVar tokens fail closed, then are reset by the test.
7. A first result-factory probe that injects a partial function fails closed.

## Security scope and limitations

This finite runtime-type quarantine does not establish universal integrity for opaque custom objects, native extensions or compromised Python interpreters. Snapshot checks cannot detect mutations fully reverted between checkpoints. Receipt artifacts remain unsigned and do not confer release authority.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic regression jobs and independent unsigned receipt-pair verification, plus independent human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
