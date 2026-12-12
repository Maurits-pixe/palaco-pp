# PALACO-PP v81 — Independent Result Journals (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## v80 remediation
The previous v80 build had an isolated regression-test failure: its deliberately mocked `_makeResult` function was rejected by the earlier v77 parameter guard before the v80 output check could execute. The regression test now isolates that earlier guard only in the synthetic test setup; **production security checks are not weakened**. CI success for the revised code is still subject to the actual GitHub Actions run.

## v81 security change
Two result objects may have distinct identities yet share a mutable evidence list. v81 requires every one of the seven custom audit journals and five standard `unittest` journals in both factory probe results to be distinct concrete, empty lists. This prevents cross-result evidence aliasing and accidental sharing between different journals of the same result. A mismatch fails closed before tests execute.

## Five regressions
1. Independent journal lists are accepted.
2. Cross-result shared custom journals are rejected.
3. Cross-result shared standard journals are rejected.
4. Within-result journal aliases are rejected.
5. The full factory probe rejects two distinct result objects with an aliased journal.

## Boundaries
This is an in-process checkpointed integrity test, not independent interpreter/host attestation. Two preflight results cannot prove every later result is clean or independent. No merge, production deployment, identity issuance or P.P.-number issuance is authorized. HOLD / DENY remains mandatory.
