# PALACO-PP v180 — Global Callback Execution Metadata Container Identity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v179 final commit `84040dcf534c436fe8bd56b95f8d9b1a79e025de` completed GitHub Actions run 47989619944 SUCCESS on Python 3.11, Python 3.12 and independent verification of two unsigned receipts. The earlier v178 exact final workflow was cancelled, rather than a definitive PASS. The v179 result covers successor state but does not change the historical workflow conclusion.

## Threat addressed

v179 pins the code object of a referenced global Python function, but the callback can retain function and code identity while its positional defaults, keyword-only defaults or annotation dictionary is replaced by another object with equal content.

v180 expands each v179 global name binding proof to seven fields: `(name, present, object, code, positional_defaults, keyword_defaults, annotations)`. For exact Python function references, verification requires exact identity of all three additional metadata containers. For non-function global bindings, the extra fields are `None` and the prior presence/identity check applies. The implementation never invokes the referenced callback or custom equality hooks and does not recursively traverse arbitrary global executable objects.

## Eight synthetic regressions

1. Unchanged referenced global callback metadata accepted.
2. Equal-content positional defaults replacement rejected.
3. Equal-content keyword defaults replacement rejected.
4. Equal-content annotations replacement rejected.
5. The same change detected in a function nested inside a metadata payload.
6. Nonfunction global binding continues to verify.
7. Truncated legacy four-field binding proof rejected.
8. v179 referenced global function code replacement still rejected.

## Security limits

Identity checks detect substitutions of the containers but not in-place mutations inside unchanged container objects. Additional structural/deep validation is future work and must remain bounded to prevent cycles or arbitrary hooks. These are in-process observations, not durable cryptographic attestations, and cannot detect a change that was fully restored before verification.

Only an exact-final-commit GitHub Actions SUCCESS with Python 3.11/3.12 and independent unsigned-receipt-pair verification permits a definitive v180 PASS statement.

**GO-13 DRAFT / HOLD / DENY.** No merge, registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
