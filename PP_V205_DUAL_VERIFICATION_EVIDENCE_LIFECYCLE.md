# PP v205 — Dual Verification Enforcement Across Evidence Lifecycle

DRAFT / HOLD / DENY. No issuance, merge or deployment.

One-hop dependency metadata verification now requires both the primary recursive leaf verifier and the separately implemented iterative verifier to accept the stored leaf proof. Snapshot construction already required both since v204. Four new regressions cover both paths being invoked, secondary rejection, primary false acceptance after mutation, and primary rejection despite secondary acceptance.

Scope: the guarded snapshot and one-hop dependency paths, not every direct invocation of the primary helper. Algorithmic independence is within one process, not external cryptographic attestation or atomic synchronization. Validate CI against the exact final commit.
