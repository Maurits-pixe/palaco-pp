# PALACO-PP v170 — Nested Function Attribute Dictionary Integrity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v169 final commit `072a8548844ddfa36c14766bcbf69caef817949c` completed GitHub Actions run 47983526238 SUCCESS with Python 3.11 and 3.12 synthetic recovery checks and independent comparison of both unsigned receipts. Passing CI does not authorize identity or P.P.-number issuance, release or production.

## Threat and control

A Python function can retain identity, executable code, defaults and annotations while attributes in its `__dict__` change. v170 extends the bounded metadata snapshot to the concrete function attribute dictionary obtained by `vars(fn)`. Only exact supported metadata is structurally verified; unknown values, cycles or depth/node-budget overruns fail closed. No supplied function is executed and the inspector does not call arbitrary user-supplied equality, serialization or repr hooks.

Existing v167 function code, v168 positional/keyword defaults and v169 annotation guards remain present in the same verification branch.

## Eight synthetic regressions

1. Unchanged custom attributes accepted.
2. Added function attribute detected.
3. Deleted function attribute detected.
4. Replaced function attribute detected.
5. Nested mutable attribute data modification detected.
6. Unsupported native object in function attribute dictionary rejected.
7. Self-referential function attributes fail closed under the recursion budget.
8. Function code/default/annotation controls remain effective.

## Limits and governance

Snapshot verification establishes present structural consistency, not a tamper-evident history. Functions with unsupported custom attributes may now be rejected intentionally. Other function state, closure cells, global namespace references, built-in executable types and descriptors still require independent review.

Only completed CI SUCCESS on the **exact final v170 commit** (Python 3.11, Python 3.12 and independent unsigned receipt pair verification) qualifies as definitive v170 CI PASS. Unsigned receipts are never authorization.

Maintain **GO-13 DRAFT / HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
