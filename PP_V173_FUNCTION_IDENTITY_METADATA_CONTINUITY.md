# PALACO-PP v173 — Function Identity Metadata Continuity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v172 final commit `4d2f336393c19aedafe51da81340329f4fd6049e` passed GitHub Actions run 47985900292, with successful Python 3.11 and 3.12 synthetic recovery checks and independent verification of two unsigned receipts. This does not constitute authority to release or issue P.P. numbers.

## Threat addressed

Python function `__name__`, `__qualname__`, `__module__`, and `__doc__` can change while function identity, executable code, defaults, annotations, custom attributes, and closure cells remain unchanged. Such changes could alter labels, audit attribution, or human-readable provenance.

v173 binds exact current values of all four fields using the existing bounded metadata snapshot and verification path. The frozen closure proof remains the last evidence component, preserving v171/v172 test-inspection compatibility. Unsupported native objects in these fields fail closed. No supplied function is executed.

## Eight synthetic regressions

1. Unchanged metadata accepted.
2. Function name replacement detected.
3. Qualified name replacement detected.
4. Module attribution replacement detected.
5. Documentation replacement detected.
6. Nested function-name mutation detected.
7. Unsupported native module metadata rejected.
8. Prior closure-cell mutation detection retained.

Existing v171 forged-cell proof regression is updated to use the current tagged snapshot shape. Tests are synthetic only.

## Security and verification limits

Current-state comparison is not historical tamper evidence; mutation and restoration may not be detected. Functions can also depend on global namespace bindings, built-in executable types and descriptors not covered by this v173 change. Any CI PASS claim requires completed GitHub Actions success at the **exact final v173 commit**, on Python 3.11, Python 3.12 and independent unsigned-receipt-pair verification.

Maintain **GO-13 DRAFT / HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
