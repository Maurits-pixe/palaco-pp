# PALACO-PP v167 — Nested Function Code Identity Binding (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v166 final commit `b94785e89d945fc243a7701518d4223668eda088` completed GitHub Actions run 47792164531 successfully on Python 3.11, Python 3.12 and independent unsigned-receipt-pair verification. These are test outcomes, not authority to issue identities or release.

## Threat and change

A Python function can retain object identity while its `__code__` attribute is replaced. Under the general opaque-metadata path, an unchanged function identity alone is insufficient to attest that its executable behavior is unchanged. v167 introduces a dedicated `function_code` metadata snapshot containing the exact function and code-object identities. The verification checks both identities, including in nested metadata, without invoking the function.

## Seven synthetic regressions

1. Unchanged function/code pair accepted.
2. In-place function code replacement detected.
3. Reverting to exactly the original code object restores snapshot match (this is not historical tamper evidence).
4. Function-object substitution detected.
5. Nested function-code replacement detected.
6. Malformed code snapshot rejected.
7. Supported nested scalars and containers remain compatible.

## Boundaries and limits

This check detects *current* code-object divergence; it is **not** anti-rollback or a guarantee of append-only mutation history. Other mutable Python function properties, built-in executable types and descriptors still require independent review and may have separate integrity controls. No claim is made that arbitrary function metadata is immutable. No network, production identity, P.P. records or registration operations are used in synthetic regressions.

Only successful checks at the exact final commit may be called v167 CI PASS. Maintain **GO-13 DRAFT / HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
