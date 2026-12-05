# PALACO-PP v150 — Archive Handle State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor and CI boundary

The last independently confirmed exact-final-commit PASS before this build was v146, GitHub Actions run 47497127285 on commit `8f818d7430ea4625e174a4cffb6bfb963deff08c`. At the start of v150, the v148 final run 47497843318 was CANCELLED and the v149 final run 47498101262 was QUEUED. No PASS is assumed for these later builds.

## New protection

The bounded factory metadata snapshot refuses archive handles in these type families:

- `zipfile.ZipFile` and subclasses — archive member listings, open member streams, write offset and closure state may change without replacing the archive object.
- `tarfile.TarFile` and subclasses — entries, cursor offsets, reading and writing state may change under the same object identity.

The guard uses `type(item)` with `issubclass`; the verifier does not call `namelist`, `read`, `getmembers`, `extract`, `extractall`, `writestr`, `addfile`, or any overridden instance hook on metadata-supplied archive values. Nested metadata receives the same quarantine. No regular archive activity is changed outside the metadata snapshot.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. ZIP handle rejected before and after adding an entry, and after close.
3. TAR handle rejected before and after adding an entry, and after close.
4. Subclass of ZipFile rejected without reading, listing or representation hooks.
5. Subclass of TarFile rejected without listing, extraction or representation hooks.
6. Rejecting ZIP handle leaves its member index unchanged.
7. Injecting an in-memory ZIP handle during the first result factory probe fails closed.

Regression tests create archive buffers only in memory. There are no filesystem writes, external extraction, network connections, production identity changes, or P.P.-number issuance.

## Security scope and limitations

This finite runtime-family quarantine is not a universal proof of arbitrary custom object immutability or of an uncompromised host. Other opaque identity-fallback paths require audit; transient mutations reverted between checkpoints can remain undetected. The CI receipts remain unsigned and cannot grant authorization.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic recovery checks and independent unsigned receipt-pair verification followed by independent human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
