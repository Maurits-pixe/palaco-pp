# PALACO-PP v181 — Global Callback Nested Metadata Continuity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v180 exact final commit `73cbceadc6983aacdef1e80df18ddbe4aad5c95f` completed GitHub Actions run 47989959198 SUCCESS: Python 3.11, Python 3.12 and independent unsigned-receipt-pair verification all succeeded. This does not constitute authorization.

## New security boundary

v179 bound referenced global function code object identities; v180 bound their positional defaults, keyword-only defaults and annotation container identities. But those containers can retain identity while their **interior mutable contents change**.

v181 stores a bounded structural snapshot of each of those three metadata channels for every global name that refers to an exact Python function. Verification compares current structure with the saved snapshot in addition to the prior global function identity, code-object identity and top-level metadata identities. The metadata freezer traverses exact supported types only, has depth/node budgets, rejects cycles and unsupported mutable or opaque types, and never invokes the callback or arbitrary equality/serialization hooks. Unsupported metadata causes snapshot failure (fail-closed).

The global binding proof now has eight fields: `(name, present, object, code, positional_defaults, keyword_defaults, annotations, frozen_metadata_channels)`. The referenced global function's **own globals and arbitrary callable dependencies** are not recursively traversed.

## Eight synthetic regressions

1. Unchanged nested callback metadata accepted.
2. In-place positional-default list mutation detected.
3. In-place nested keyword-default dictionary/list mutation detected.
4. In-place nested annotation mutation detected.
5. The same mutation detected for a function nested in metadata.
6. Unsupported opaque callback metadata fails closed.
7. Truncated legacy global binding proof rejected.
8. v179 code identity and v180 metadata container identity checks retained.

## Known limitations

Only present runtime state is checked; change-and-restore may evade later verification. Mutable global nonfunction objects and dynamic imports/globals remain outside this specific proof. Identity or structural comparisons are **not** cryptographic attestation, a durable audit trail, or authorization.

A definitive v181 CI PASS requires GitHub Actions SUCCESS on the **exact final v181 commit**, including Python 3.11, Python 3.12 and independent unsigned-receipt-pair verification.

**GO-13 DRAFT / HOLD / DENY.** No merge, registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
