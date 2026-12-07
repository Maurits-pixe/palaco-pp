# PALACO-PP v168 — Nested Function Default Argument Continuity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v167 final commit `ec14f245ff1f573f8b28bb97d8db53c63401e156` completed GitHub Actions run 47841380533 SUCCESS on Python 3.11, Python 3.12 and independent unsigned-receipt-pair verification. This does not constitute release authorization.

## New protection

v167 pinned nested Python functions and their executable code object, but positional `__defaults__` and keyword `__kwdefaults__` may change independently of function/code identity. v168 adds bounded structural snapshots of both default-argument channels, using the existing fail-closed metadata freezer. The function itself and user-supplied callbacks are not invoked. Reassignment and in-place mutation of supported default containers are detected during verification. Unsupported opaque default objects fail closed.

## Eight synthetic regressions

1. Unchanged positional and keyword defaults remain accepted.
2. Reassigned positional default tuple detected.
3. Reassigned keyword-default dictionary detected.
4. In-place mutation of list default detected.
5. In-place mutation of nested keyword default detected.
6. Nested callback function default mutation detected.
7. Unsupported native/opaque default rejected.
8. v167 code-object swap detection retained.

## Limitations and authorization boundary

Snapshot comparison detects current differences, not temporary change-and-restore history. Function annotations, custom attributes, closure contents, global bindings, and other executable types require separate integrity review and may be guarded elsewhere. This addition is synthetic and neither issues identity nor modifies P.P.-number records.

Only completed CI SUCCESS on the **exact final v168 commit** can be called definitive v168 CI PASS. Maintain **GO-13 DRAFT / HOLD / DENY**: no merge, registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
