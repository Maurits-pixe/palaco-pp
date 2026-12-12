# PALACO-PP v179 — Global Function Code Object Continuity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Predecessor state

The v177 final commit `fe45240e320b2a34677d70b9d619f5cf8c6b31f3` passed GitHub Actions run 47988833347, including Python 3.11 and 3.12 and independent unsigned-receipt-pair verification. At v179 development start the v178 exact final workflow 47989291231 was still in progress (Python 3.12 succeeded; Python 3.11 remained in progress). v178 is not assumed to be a definitive PASS without its final outcome.

## Threat addressed

v178 detects replacement of a global name binding but cannot detect in-place replacement of the `__code__` attribute of an *existing global Python function* that retains its exact object identity. Such a mutation can silently alter behavior without changing the importing function's code, globals dict, closure, defaults or annotations.

v179 records the exact code-object identity for each global name binding whose current value is an exact `types.FunctionType`. Verification requires the global name to resolve to the original function **and** that function's `__code__` to remain identical. Non-function names preserve the v178 identity/presence checks. The snapshot is bounded by the existing maximum of 256 names and never executes referenced callbacks or performs custom comparisons.

## Eight synthetic regressions

1. Unchanged global callback code accepted.
2. In-place callback code-object replacement rejected.
3. Same mutation rejected when the referencing function is nested inside metadata.
4. Substitution of the referenced global function still rejected.
5. Non-function global value continues to be supported.
6. Forged function-code proof rejected.
7. Truncated legacy proof rejected.
8. Previously missing global name newly defined later rejected.

## Explicit limits

This check does not freeze all attributes, defaults, closures or *globals of the referenced function itself*, and does not recursively traverse referenced executable objects. It also does not inspect built-in module attributes, dynamic global name resolution or mutable non-function global data. In-memory identity checks do not prove historical continuity against change-and-restore.

Definitive PASS requires GitHub Actions SUCCESS on the **exact final v179 commit**, including Python 3.11, Python 3.12 and independent verification of two unsigned receipts.

**GO-13 DRAFT / HOLD / DENY.** No merge, registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
