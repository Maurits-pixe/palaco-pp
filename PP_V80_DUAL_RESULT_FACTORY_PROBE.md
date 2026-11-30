# PALACO-PP v80 — Dual Result Factory Probe (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Security change

Prior versions validate an inert result-factory output before running security tests. v80 now obtains **two separately retained results** from `TextTestRunner._makeResult()` before execution. The objects must have distinct identities and both must satisfy the exact `TrackingTextTestResult` type, the pinned callback bindings, a zero test count, seven empty audit journals, and the empty standard unittest result journals and default flags.

This detects factories that reuse the same result object or switch to a contaminated/untracked second result. An invalid pair returns a nonzero fail-closed verdict before executing test suites.

## Five regressions
1. Two separate clean results are accepted.
2. A factory reusing one object is rejected.
3. A factory contaminating the second result's evidence is rejected.
4. A factory returning an untracked second result is rejected.
5. The strict runner blocks a reused factory result with HOLD / DENY.

## Limitations
Two probes are still a finite in-process check. They cannot exclude a stateful factory producing valid results twice and a malicious result on the third call, temporary mutations restored between checkpoints, or tampering with the interpreter/host. The probe itself runs no test cases and grants no authorization.

**No merge, production deployment, identity issuance or P.P.-number issuance.**
