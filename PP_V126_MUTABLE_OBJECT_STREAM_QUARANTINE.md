# PALACO-PP v126 — Mutable Object & In-Memory Stream Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

v125 exact-head GitHub Actions run 47379865717 completed SUCCESS for Python 3.11 and 3.12 and the unsigned dual-receipt verification job. Passing synthetic checks does not grant authorization.

## New protection

Through v125, mutable standard-library containers such as deque, defaultdict, array and mapping proxies were rejected if present in the bounded stream-method metadata snapshot. Additional mutable standard-library holders and in-memory I/O streams were still accepted as opaque identity references: their internal state can change without altering object identity.

v126 additionally quarantines these **exact standard-library types**:
- `io.BytesIO` and `io.StringIO` (mutable memory buffers and stream positions)
- `types.SimpleNamespace` (mutable attribute holder)
- `collections.ChainMap` (view over mutable backing mappings)
- `collections.UserString` (replaceable `data` state)

The snapshot refuses these values at any visited depth without invoking their user-provided equality/iteration hooks; all previous nested content, alias, buffer and float checks remain in effect. This is intentionally *not* a change to the `unittest.TextTestRunner` legitimate output delegate; only unexpected metadata values are quarantined.

## Five regressions

1. Supported exact built-in nested metadata accepted.
2. BytesIO and StringIO metadata rejected.
3. SimpleNamespace and ChainMap metadata rejected.
4. Nested UserString metadata rejected.
5. The first factory probe injecting a StringIO into wrapper function attributes fails closed.

## Security limits

Other custom classes and native mutable objects can still remain opaque identity-bound values; these controls are neither universal object immutability enforcement nor independent runtime attestation. Changes restored between checkpoints, compromised interpreter internals and native I/O changes remain outside the proof.

**GO-13 HOLD / DENY.** No merge, registration, P.P.-number issuance, release, production deployment or publication. Exact-final-head CI and independent review remain required.
