# PALACO-PP v157 — Serialization Runtime State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v156 GitHub Actions run 47506388115 completed SUCCESS on exact commit `e15b0329af8f62f4af8c25e4d2b875f95a47622c`. Both Python 3.11 and 3.12 synthetic recovery checks and independent verification of two unsigned receipts succeeded. CI does not authorize identity, P.P.-number issuance, release or production.

## New protection

The bounded factory metadata snapshot now rejects objects derived from these standard-library serialization families:

- `pickle.Pickler`: memo and stream writer state can change as objects are serialized.
- `pickle.Unpickler`: stream position and deserialization state can change without replacement of the reader.
- `json.JSONEncoder`: encoder configuration, such as key sorting, and subclass-defined state can be modified.
- `json.JSONDecoder`: decoder configuration and arbitrary subclass or instance state can change.

The guard uses `type(item)` with `issubclass`; the verifier does not call `dump`, `load`, `encode`, `decode`, instance repr methods, or any supplied serializing hooks. It never deserializes untrusted metadata. Supported nested metadata receives the same quarantine, while exact supported scalars and containers remain unchanged.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. Pickler rejected before and after serializing a synthetic in-memory object.
3. Unpickler rejected before and after reading a synthetic in-memory payload.
4. JSONEncoder rejected before and after an encoder configuration mutation.
5. JSONDecoder rejected before and after a synthetic instance-state mutation.
6. Hostile JSONEncoder and JSONDecoder subclasses rejected without executing encode/decode/repr hooks.
7. Injected Pickler during the first result factory probe fails closed.

Tests use only synthetic, in-memory streams and data, and do not read untrusted pickle files or modify production systems.

## Scope, CI and release boundary

This finite runtime-family quarantine is not universal proof of arbitrary custom object immutability or of an uncompromised interpreter. Other opaque identity-only fallback paths require independent review. An exact-final-commit PASS must include Python 3.11 and 3.12 synthetic security checks and independent receipt-pair verification; unsigned receipts are not release authorization.

Maintain **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
