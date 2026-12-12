# PALACO-PP v165 — Stateful Instance Metadata Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor
The exact v164 final commit `2792cc1f13aa193cab99952b10ff4c0d07c30e69` completed GitHub Actions run 47782866974 with SUCCESS on Python 3.11, Python 3.12 and independent comparison of both unsigned receipts. These checks do **not** authorize release.

## Threat addressed
An unrecognized custom object can retain the same Python identity after mutation of its instance `__dict__` or `__slots__`. The previously permitted opaque identity-only fallback could therefore overlook altered metadata.

## Implementation
Before the fallback, inspect concrete class namespace dictionaries along the MRO, not untrusted instance state. Reject types exposing an instance dictionary or slot declarations. Reject non-standard metaclasses. Do not invoke user-provided instance `__getattribute__`, equality, repr, iteration or serialization hooks. Existing code/function metadata types remain handled by the separately pinned execution/code snapshot checks. Supported exact built-in containers and scalar values remain accepted.

## Seven synthetic regressions
1. Exact supported scalar and container metadata still passes snapshot verification.
2. Custom instance dictionary rejected before and after mutation.
3. Slot-only instance rejected before and after mutation.
4. Inherited slot instance rejected when nested.
5. Hostile instance hooks not invoked.
6. Plain `object()` opaque identity still round-trips.
7. Factory probe injecting a mutable custom instance fails closed.

## Review and limitations
This is a narrowing of the opaque fallback, **not** a proof that every remaining opaque value is immutable. Additional independent audit must cover mutable extension types, native state, and test coverage. Only completed exact-final-commit CI SUCCESS counts as v165 CI PASS; non-signed receipts never constitute authorization.

No merge, publication, account registration, P.P. number issuance, or deployment under GO-13.
