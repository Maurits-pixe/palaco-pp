# PP v209 — Verifier Baseline Self-Integrity & Tamper Detection

DRAFT / HOLD / DENY. No issuance, merge or deployment.

A closure captures the original baseline tuple, baseline checker and checker code object at module initialization. The gateway requires the integrity predicate at entry and continuity checkpoints, rejecting replacement of these anchored references. Five regression methods cover unchanged baseline, equal tuple replacement, checker replacement, checker code copy and coordinated verifier/baseline substitution. Historical V203–V207 instrumentation tests explicitly mock the new integrity predicate as well as the baseline predicate; V209 tests exercise real predicates.

Scope: the closure and its global binding remain mutable in-process; this is not an external trust root and does not establish protection against arbitrary process compromise, ABA changes or atomicity. CI must be checked against the exact final commit.
