# PALACO-PP v172 — Closure Binding Cardinality & Alias Integrity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v171 final commit `e4e7bf630d76e9722511df89f5c20bf8761282f1` completed GitHub Actions run 47985562134 SUCCESS on Python 3.11, Python 3.12 and independent unsigned-receipt-pair verification. This does not constitute release authorization.

## New security boundary

v171 captured closure cells and current contents, but its proof did not explicitly bind the ordered `co_freevars` names or reject duplicate cell identities. v172 records each closure entry as `(freevar_name, cell_identity, frozen_cell_contents)`. It enforces:

- Exact cardinality agreement between free-variable names, cells and evidence entries.
- Unique free-variable names and unique cell identities; aliases fail closed.
- The original order and name-to-cell relationship.
- Existing bounded content verification without evaluating captured functions.

A closure-free function remains accepted. Unsupported, malformed or cyclic content retains the existing fail-closed behavior.

## Eight synthetic regressions

1. Valid single captured variable.
2. Valid pair of distinct captured variables.
3. Forged variable name rejected.
4. Reordered binding evidence rejected.
5. Aliased closure cells rejected.
6. Cardinality mismatch rejected.
7. Function without a closure remains accepted.
8. v171 closure-content mutation detection remains effective.

One existing v171 forged-cell regression is updated for the expanded proof format.

## Limitations and GO-13

The check validates current identity, ordering, and metadata content, not a tamper-evident historical record. Changing then restoring a value may escape detection. Other global namespace bindings and executable metadata remain subject to independent review.

Only a completed GitHub Actions SUCCESS on the **exact final v172 commit**, with Python 3.11/3.12 and independent unsigned-receipt-pair verification, permits a definitive v172 CI PASS statement.

**GO-13 DRAFT / HOLD / DENY.** No merge, registration, P.P.-number issuance, release, publication, or production deployment without separate authorization and human review.
