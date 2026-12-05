# PALACO-PP v130 — Exception and Bound Method Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v129 GitHub Actions run 47486118299 completed SUCCESS on exact commit `b794c1164a900c2962b5fc95edc3978dddceee61` for Python 3.11, Python 3.12 and the unsigned dual-receipt verification job. Passing these tests does not confer authorization.

## New protection

The bounded metadata freeze now rejects:
- Instances of `BaseException` and every subclass (including custom exceptions), because `args`, `__traceback__` and custom state can change with object identity intact.
- Exact `types.MethodType` bound Python methods, because the receiver may mutate without changing the method object.
- Exact `types.BuiltinMethodType` bound built-in methods, which likewise reference receiver state.

Rejection is based on the concrete `type(item)` with `issubclass` for exceptions or exact-type comparison for bound methods. It does not invoke exception attributes, string conversion, or bound methods. The rejection applies at any supported nesting depth in metadata. Previously supported exact built-ins remain accepted.

## Seven regression cases

1. Supported exact built-in metadata remains accepted.
2. Exception instances are rejected before and after mutations to their arguments.
3. Nested exceptions carrying tracebacks are rejected.
4. Custom exception subclasses are rejected without executing instance hooks.
5. Python bound methods are rejected despite receiver mutation.
6. Bound built-in methods are rejected at nested depth.
7. Injecting an exception during the first result factory probe fails closed.

## Security limitations

This is a finite extension to an identity-based snapshot algorithm, not a proof of arbitrary opaque object immutability. In-process checks do not protect against a hostile interpreter, native memory modification, or state changes reverted between checkpoints. Unsigned CI receipts are not release authorizations.

## Release boundary

Require exact-final-commit success of the Python 3.11 and 3.12 synthetic recovery checks, the unsigned receipt-pair verification gate and independent human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
