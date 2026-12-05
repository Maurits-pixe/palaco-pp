# PALACO-PP v67 — TestSuite Instance Method Integrity (DRAFT)

Status: DEVELOPMENT GO; AUTHORIZATION HOLD / DENY; issuance NOT_AUTHORIZED; deployment BLOCKED.

## Scope
The strict offline synthetic runner now checks that the five audited methods
`addTest`, `addTests`, `countTestCases`, `__iter__` and `run`
on each exact `unittest.TestSuite` object resolve to the intended class
function rather than being shadowed in the instance dictionary.
Nested suites are traversed and inspected before executing the combined suite.

This complements v66 class-method function/code-object snapshots. The checks
run on each loaded suite, before combined execution, and on the combined suite
after execution. Nested suite objects may be consumed by unittest execution;
the post-run check covers the combined suite only.

## Negative tests
1. A normal nested suite passes the instance binding check.
2. Instance-level `run` override fails closed.
3. Instance-level `countTestCases` override in a nested suite fails closed.
4. Instance-level `run` override injected during execution fails closed.

## Security limitations
- No independent attestation of Python, its runtime, the operating system or CI host.
- This does not prove that transient tampering between checkpoints is impossible.
- A hostile process with arbitrary interpreter control may also modify checks.
- All receipts and CI signals remain observations, never owner authorization.
- No merge, deployment, identity issuance or P.P.-number issuance is authorized.

CI is only considered verified when the workflow attached to the final
commit succeeds. No success is presumed by writing this document.
