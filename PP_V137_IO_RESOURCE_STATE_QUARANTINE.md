# PALACO-PP v137 — I/O Resource State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v136 GitHub Actions run 47489783419 completed SUCCESS on exact commit `ae52465874661919aae8f25774b34e07d8c06f97` across Python 3.11, Python 3.12 and the unsigned dual-receipt verification job. Passing synthetic checks does not grant authorization.

## New protection

The bounded factory metadata snapshot now refuses objects of classes derived from `io.IOBase`, including `io.RawIOBase`, `io.BufferedIOBase` and `io.TextIOBase` implementations and subclasses. These I/O resources can change their file position, buffer, contents, flush status and open/closed state while their Python object identity remains unchanged.

The guard uses `type(item)` with `issubclass` against `io.IOBase`. It never calls a metadata-supplied stream's `read`, `write`, `seek`, `readable`, iteration, or descriptor hooks to determine whether it is supported. It applies at every supported nested metadata level. Ordinary `unittest.TextTestRunner` output streams are outside this metadata snapshot path and continue functioning.

## Seven regression tests

1. Supported exact built-in metadata still snapshots and verifies.
2. Buffered temporary file handles fail closed.
3. Nested text-file streams fail closed.
4. BufferedReader and BufferedWriter instances fail closed.
5. A hostile IOBase subclass is rejected without invoking read/iteration hooks.
6. BytesIO fails closed before mutation, after mutation and after close.
7. Injecting a buffered I/O handle during the first result factory probe fails closed.

## Security scope and limitations

This finite runtime-family quarantine does not prove arbitrary custom object immutability, secure the filesystem, or detect changes performed and fully reverted between snapshots. It does not substitute for operating-system isolation, external artifact provenance or independent review. Receipts remain unsigned and cannot grant release authority.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic recovery checks and independent unsigned receipt-pair verification, followed by human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
