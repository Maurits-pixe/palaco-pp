# PALACO-PP v151 — MIME Message State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Predecessor verification boundary

At the beginning of v151, the last confirmed full exact-final-commit PASS was v146, GitHub Actions run 47497127285 on commit `8f818d7430ea4625e174a4cffb6bfb963deff08c`. The v149 final run 47498101262 was QUEUED and v150 final run 47498411582 was PENDING; v147 and v148 final runs had been CANCELLED. No cancelled, queued or pending run is treated as PASS.

## New protection

The bounded factory metadata snapshot now rejects objects derived from `email.message.Message`, including `email.message.EmailMessage`, MIME multipart and text classes, and arbitrary subclasses. These objects contain mutable headers, payloads, content types, boundaries and policies. Identity-only snapshots cannot attest their contents.

Classification relies on `type(item)` with `issubclass`; the verifier does not parse, serialize, iterate over headers, read payloads, or call any message-supplied instance hooks. The guard applies at all supported nested metadata depths. Existing exact primitive/container support is unchanged.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. Message rejected before and after a header mutation.
3. EmailMessage rejected before and after a payload mutation, including nested metadata.
4. MIMEMultipart and MIMEText rejected when nested.
5. Hostile Message subclass rejected without header access, serialization or repr hooks.
6. Rejection leaves message headers and payload unchanged.
7. Injected EmailMessage during first result factory probe fails closed.

Tests use only synthetic, in-memory email message objects; they do not send mail or access network or production data.

## Security scope and limitations

This finite runtime-family quarantine is not a universal proof of arbitrary custom object immutability and does not attest unrelated email wrappers or an uncompromised interpreter. Other opaque identity-only fallback paths require independent review. Transient mutations fully reverted between checks can remain undetected. The CI receipts remain unsigned and cannot grant authorization.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic recovery checks and independent unsigned receipt-pair verification followed by independent human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
