# PALACO-PP v123 — Mutable Byte Buffer Continuity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

v122 exact-head GitHub Actions run 47374808792 completed SUCCESS for the Python 3.11 and 3.12 synthetic recovery security jobs plus the unsigned dual-receipt verification job. Passing synthetic CI checks does not grant authorization.

## New protection

Earlier bounded metadata snapshots treated built-in `bytearray` values as opaque, checking only their identity. A bytearray can change its content in place without replacing its object, so such changes were not detected.

v123 retains exact bytes via `bytes(value)` for built-in `bytearray`, limited to 65,536 bytes per buffer, and checks those bytes at each verification checkpoint. The v121 strong-reference identity snapshot additionally tracks `bytearray` instances at their structural paths so that an equal-content replacement or alias split fails closed. It refuses `memoryview` objects rather than silently accepting writable views into native/external memory. Standard depth 8, 256 visited nodes and string-only dictionary keys still apply.

## Five regressions

1. Unchanged bytearray contents and identity accepted.
2. In-place bytearray mutation denied.
3. Equal-content bytearray replacement denied by identity.
4. Oversized bytearrays and memoryviews fail closed.
5. First factory probe mutating a function-attribute bytearray denied.

## Boundaries

Other arbitrary mutable custom objects, `set`, native buffer providers and mutations undone between checkpoints are not independently validated. This is checkpoint-based in-process assurance, not a cryptographic attestation of the interpreter, native I/O, host, CI provider or runtime origin. A green synthetic CI does not authorize identity registration, P.P.-number issuance, release or production.

**GO-13 HOLD/DENY.** No merge, registration, issuance, deployment or publication. Exact final commit CI and independent review remain required.
