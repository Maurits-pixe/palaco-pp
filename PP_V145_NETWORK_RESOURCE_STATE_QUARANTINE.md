# PALACO-PP v145 — Network Resource State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v144 GitHub Actions run 47496310038 completed SUCCESS on exact commit `dcbd743291e637f53b5f7b8ff45e969ef0bfbf0a`, including both Python 3.11 and 3.12 synthetic recovery checks and independent verification of the two unsigned receipts. Synthetic CI does not authorize identity, P.P.-number issuance, release or production.

## New protection

The bounded factory metadata snapshot now rejects objects derived from these classes:

- `socket.socket` — live socket handles can connect, disconnect, send, receive or close without changing object identity.
- `selectors.BaseSelector` — selection registrations and readiness tracking can change in place.
- `ssl.SSLContext` — TLS trust settings, ciphers, verification and related policy can change while context identity remains stable.

Detection uses only `type(item)` with `issubclass`; the verifier does not call `connect`, `send`, `recv`, `select`, `register`, TLS handshake methods, conversion hooks or other metadata-supplied instance operations. Supported nested metadata is covered. Tests do not establish network connections or request certificates.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. An unconnected socket is rejected both before and after close.
3. A custom socket subclass is rejected without running its connect, send or repr hooks.
4. A default selector is rejected at nested depth without selecting.
5. A custom selector subclass is rejected without selection or registration hooks.
6. A TLS context and its subclass are rejected before and after a local policy mutation, without handshake.
7. Injecting an unconnected socket during the first result factory probe fails closed.

## Security scope and limitations

This finite runtime-family quarantine is not universal attestation of arbitrary custom network wrappers or native extensions, and does not provide network isolation. Identity snapshots cannot detect all transient changes reverted before verification. CI receipts are unsigned and do not provide authorization.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic recovery tests and independent unsigned receipt-pair verification followed by independent human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
