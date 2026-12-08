# PALACO-PP v188 — One-Hop Callback Dependency Execution Metadata Identity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Predecessor state

The exact-final v187 workflow 48001087268 remained pending at the start of v188 engineering; therefore v187 is not reported as definitively passed. The preceding v186 exact-final workflow 48000432969 completed SUCCESS on Python 3.11, Python 3.12 and independent unsigned-receipt-pair verification.

## New threat boundary

v187 binds the code-object identity of an exact Python function referenced by a callback's own global name. That referenced function can keep its identity and code while its positional defaults, keyword-only defaults or annotation dictionary is replaced by another object with equal contents.

v188 adds three **one-hop top-level metadata identity checks** to each referenced function binding: `__defaults__`, `__kwdefaults__` and `__annotations__`. The bound tuple now contains seven fields:
`(global_name, present, original_object, original_code, positional_defaults, keyword_defaults, annotations)`.

Verification requires all three top-level metadata objects to have the same object identity as at snapshot time, while retaining the v187 function identity and code-object checks and the v186 global namespace/name presence requirements. Nonfunction global bindings use `None` in the additional fields. No transitive functions are invoked or recursively traversed.

## Eight synthetic regressions

1. Unchanged one-hop execution metadata accepted.
2. Equal-content positional defaults tuple replacement rejected.
3. Keyword-only defaults dictionary replacement rejected.
4. Annotation dictionary replacement rejected.
5. The same change detected in a nested function metadata payload.
6. Nonfunction global dependency remains supported.
7. Forged or legacy four-field binding proof rejected.
8. v187 referenced function code-object replacement still rejected.

The v187 test assertion for four-field binding proof arity is updated to seven, retaining the rejection semantics.

## Limits

v188 detects replacement of the *top-level* referenced function metadata containers, not in-place mutation of their contents or changes in nested containers that retain the parent identity. One-hop code and metadata checks do not recursively authenticate a dependency's globals, closures or arbitrary mutable state. In-memory point-in-time identity checks are not cryptographic or historical attestations.

Definitive PASS requires GitHub Actions SUCCESS on the **exact final v188 commit**, with Python 3.11/3.12 synthetic security checks and independent verification of two unsigned receipts.

**GO-13 DRAFT / HOLD / DENY.** No merge, registration, P.P.-number issuance, release, publication or production deployment without separate authorization and human review.
