# PALACO-PP v178 — Function Global Name Binding Identity Continuity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v177 final commit `fe45240e320b2a34677d70b9d619f5cf8c6b31f3` passed GitHub Actions run 47988833347, with Python 3.11 and 3.12 and independent unsigned-receipt-pair verification all SUCCESS. No authorization results from that CI outcome.

## Threat addressed

Code objects, defaults, annotations, custom attributes, closure identities, and nested metadata containers can all remain unchanged while the function resolves a *global name* to a different object. For example, a global callback reference can be redirected or removed without modifying `__code__`.

v178 snapshots the exact `__globals__` mapping identity and each name in the function's `__code__.co_names` tuple as `(name, present, identity)`. The verification requires identical presence or absence and the same value-object identity for every recorded name. Names are bounded to 256 and must be exact strings with no duplicates. No global callback is invoked and arbitrary user objects are not serialized or compared.

The new global binding proof is inserted before the final closure proof; v171-v177 tests continue to inspect the closure proof at the last tuple position.

## Eight synthetic regressions

1. Unchanged global binding accepted.
2. Global value rebound to a new object with equal contents rejected.
3. Global binding deletion rejected.
4. Introduction of a previously absent global binding rejected.
5. Equal-content global dictionary substitution rejected.
6. Rebinding detected when function is nested inside metadata.
7. Forged, truncated or alternate namespace proof rejected.
8. Function-name budget enforcement verified.

## Important limits

`co_names` includes attribute names as well as global lookup candidates; this bounded check intentionally errs toward rejecting changes to any currently recorded name. It does **not** examine mutable contents behind a global binding with an unchanged identity, nor does it fully track built-in namespace substitutions, dynamic `globals()` lookups or indirect module attributes. Those require separate controls. Snapshot comparison cannot establish historical tamper evidence.

Definitive PASS requires GitHub Actions SUCCESS at the **exact final v178 commit**, including Python 3.11, Python 3.12 and independent verification of two unsigned receipts.

**GO-13 DRAFT / HOLD / DENY.** No merge, registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
