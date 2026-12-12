# PALACO-PP v160 — CSV Stream State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v159 GitHub Actions run 47758734679 completed SUCCESS on exact commit `c4e0e64da497255b6b9e2354b37eb516c00de05e`. Both Python 3.11 and 3.12 synthetic recovery checks and independent verification of two unsigned receipts succeeded. CI does not authorize identity, P.P.-number issuance, release or production.

## New protection

The bounded factory metadata snapshot rejects stateful standard-library CSV stream object families ahead of the opaque identity fallback:

- Native `csv.reader` objects: input cursor and row state can advance while identity remains unchanged.
- Native `csv.writer` objects: output stream and writer state can change with each row written.
- `csv.DictReader` objects and subclasses: header discovery, fieldnames and row traversal can mutate in place.
- `csv.DictWriter` objects and subclasses: fieldnames and output configuration can change in place.

Known native reader/writer class objects are obtained from local empty constructors at module initialization; no metadata-supplied CSV objects are invoked to determine type. The guard checks `type(item)` with `issubclass`; the verifier does not call `next`, `writerow`, `writerows`, `fieldnames`, `repr`, or any supplied instance hooks. Nested metadata receives the same quarantine, while exact supported scalars and containers remain unchanged.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. Native CSV reader rejected before and after consuming a row; remaining row available.
3. Native CSV writer rejected before and after writing to an in-memory stream.
4. DictReader rejected without advancing or reading the header during metadata inspection.
5. DictWriter rejected before and after mutating the fieldname list.
6. Hostile DictReader subclass rejected without invoking iterator or representation hooks.
7. Injected native CSV reader during the first result factory probe fails closed.

Tests use only synthetic, in-memory CSV data and do not touch files, network resources or production identity systems.

## Scope, CI and release boundary

This finite runtime-family quarantine is not universal attestation of arbitrary custom CSV wrappers or an uncompromised interpreter. Other opaque identity-fallback paths require independent review. An exact-final-commit PASS must include Python 3.11 and 3.12 synthetic checks and independent receipt-pair verification; unsigned receipts are not release authorization.

Maintain **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
