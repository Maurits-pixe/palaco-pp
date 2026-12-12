# PP v207 — Verification Gateway Identity & Reference Continuity

DRAFT / HOLD / DENY. No issuance, merge or deployment.

The gateway captures both verifier references before execution, rejects identical callable references, and checks reference continuity before, between and after invocations. Exact Python functions additionally receive code-object identity checks. Other callable types receive identity-only checks to retain compatibility with existing instrumentation and tests. Both verdicts must remain exactly True. Five new regression methods cover verifier rebinding, code replacement, shared callable rejection and unchanged genuine verifiers.

Scope: optimistic in-process continuity during one gateway invocation. No trusted baseline before entry, no detection guarantee for ABA changes, no code-state guarantee for non-function callables, and no external attestation or atomic synchronization. Validate CI against the exact final commit.
