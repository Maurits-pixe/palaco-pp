# PALACO-PP v177 — Nested Function Metadata Container Identity Graph (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Predecessor verification

The v176 exact final commit `6fcd32b22ba30bf8d00575746e714281af06bf02` completed GitHub Actions run 47987191034 SUCCESS for Python 3.11, Python 3.12 and independent verification of two unsigned receipts. These checks do not authorize deployment or P.P.-number issuance.

## New security boundary

v174 bound the identity of four top-level Python function metadata containers, and v176 extended nested identity graphs for captured closure content. However, the child containers inside positional defaults, keyword defaults, annotations and custom function attribute dictionaries remained compared by structure only. An adversary could replace an inner list, dict or tuple with a fresh equal-content container while retaining its outer object.

v177 applies the v176 exact built-in container identity graph snapshot and verification to all four metadata channels:

- `__defaults__`
- `__kwdefaults__`
- `__annotations__`
- `vars(fn)` / function custom attribute dictionary

The existing bounded structural metadata check, top-level identity checks, and closure-cell checks remain mandatory. The closure proof stays in the last element of the function evidence tuple for compatible v171-v176 regression inspection. No arbitrary Python function or custom comparison hook is invoked. Malformed graphs and cycles fail closed.

## Eight synthetic regressions

1. Unchanged nested defaults, keyword defaults, annotations and function attribute graphs verify.
2. Equal-content nested list replacement inside positional defaults rejected.
3. Equal-content nested dictionary replacement inside keyword defaults rejected.
4. Equal-content nested list replacement inside annotations rejected.
5. Equal-content nested tuple replacement inside function attributes rejected.
6. Same replacement rejected when the function appears inside a nested metadata structure.
7. Existing in-place value mutation detection retained.
8. Forged or truncated nested identity graph evidence rejected.

## Limits and governance

In-memory object identity checks are current-state controls, not historical tamper-evident logs or cryptographic attestations. A change followed by complete restoration can evade a later snapshot comparison. Globals and unapproved executable metadata classes remain outside this specific extension.

Only a completed GitHub Actions SUCCESS at the **exact final v177 commit**, with Python 3.11/3.12 and independent unsigned-receipt-pair verification, permits a definitive v177 CI PASS statement.

**GO-13 DRAFT / HOLD / DENY.** No merge, registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
