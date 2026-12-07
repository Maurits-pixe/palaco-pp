# PALACO-PP v162 — Incremental Parser State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v161 GitHub Actions run 47761083473 completed SUCCESS on exact final commit `477318565bc5e274ad9d39d5c7e8e0ce97216771`, with Python 3.11 and 3.12 synthetic recovery checks and independent verification of two unsigned receipts. Passing CI does not authorize identity, P.P.-number issuance, release or production.

## New protection

The bounded factory metadata snapshot rejects these incremental parsing object families and subclasses ahead of the opaque identity fallback:

- `html.parser.HTMLParser`, with mutable raw input buffers, position, parser state, and callbacks.
- `xml.etree.ElementTree.XMLPullParser`, with mutable pending XML event queues and incremental parsing state.

The classifier inspects only `type(item)` with `issubclass`; the verifier does not call `feed`, `close`, `read_events`, `get_starttag_text`, user-defined representation or callback hooks. It does not feed or parse untrusted metadata. Supported nested metadata receives the same quarantine while exact built-in scalar and container snapshots remain unchanged.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. HTMLParser rejected before and after consuming a synthetic HTML fragment.
3. Partially buffered HTMLParser rejected without consuming pending input.
4. XMLPullParser rejected before and after receiving a synthetic XML fragment.
5. Nested XMLPullParser rejected without draining pending events.
6. Hostile HTMLParser subclass rejected without invoking feed, close or repr hooks.
7. Injected XMLPullParser during the first result factory probe fails closed.

All new tests use only synthetic, in-memory HTML/XML text. No external files, networking, accounts, credentials or P.P. records are touched.

## Scope, CI and release boundary

This finite runtime-family quarantine is not universal attestation of arbitrary custom parsers or an uncompromised interpreter. Other opaque identity-fallback paths remain subject to independent review. An exact-final-commit PASS must include Python 3.11 and 3.12 synthetic security checks and independent unsigned receipt-pair verification; unsigned receipts are not release authorization.

Maintain **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
