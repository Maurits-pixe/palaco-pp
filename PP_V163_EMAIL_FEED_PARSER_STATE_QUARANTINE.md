# PALACO-PP v163 — Email Feed Parser State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v162 final GitHub Actions run 47761567989 completed SUCCESS on commit `b78b466d717f5062e0400fb19bd8f068f7c825df` with both Python 3.11 and 3.12 synthetic recovery checks and independent verification of two unsigned receipts. Passing CI does not authorize identity, P.P.-number issuance, release or production.

## New protection

The bounded factory metadata snapshot rejects `email.feedparser.FeedParser` and subclasses, including `BytesFeedParser`, before the opaque identity fallback.

These incremental mail parsers accumulate partial headers, MIME boundaries, body segments and message structure in mutable internal state. Their Python identity stays the same when new chunks are fed. Classifying only by `type(item)` with `issubclass` prevents identity-only acceptance without calling `feed()`, `close()`, any parser callbacks or instance-defined hooks. Supported nested metadata receives the same quarantine, while exact supported scalars and containers remain unchanged.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. FeedParser rejected before and after processing an in-memory text message.
3. BytesFeedParser rejected before and after processing an in-memory bytes message.
4. Partially supplied mail header rejected without consuming pending input.
5. Multiple feed fragments rejected in nested metadata without draining parser state.
6. Hostile FeedParser subclass rejected without executing feed, close or repr hooks.
7. Injected BytesFeedParser during the first result factory probe fails closed.

Tests use only synthetic, in-memory mail content. No external files, inboxes, networks, accounts, credentials or P.P. records are accessed.

## Limitations, CI and release boundary

This finite runtime-family quarantine is not universal attestation of arbitrary custom mail parsers or of an uncompromised interpreter. Other opaque identity-fallback paths require independent review. An exact-final-commit PASS must include Python 3.11 and 3.12 synthetic security checks and independent unsigned receipt-pair verification; unsigned receipts are not release authorization.

Maintain **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
