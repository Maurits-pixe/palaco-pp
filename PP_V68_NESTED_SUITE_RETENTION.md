# PALACO-PP v68 — Nested Suite Retention Guard (DRAFT)

**Boundary:** development GO; authorization HOLD / DENY; issuance NOT_AUTHORIZED; deployment BLOCKED.

## Change
v67 rejected instance-level method shadowing at load time and checked the
outer combined suite after execution. v68 retains strong references to every
nested `unittest.TestSuite` instance immediately before execution and checks
their audited method bindings afterwards, even when unittest clears suite
contents. A repeated or cyclic suite object is rejected during snapshotting.

The post-execution audit checks the five suite methods `addTest`,
`addTests`, `countTestCases`, `__iter__` and `run`.
This prevents an end-of-run nested instance override from escaping the
outer-suite-only post-run audit.

## Four negative and positive regressions
1. Retained nested suite remains auditable after its contents are consumed.
2. Changed nested suite method after snapshot is rejected.
3. Duplicate/cyclic suite object references are rejected.
4. A nested method override injected during the runner execution is rejected.

## Limitations
Checks occur at defined checkpoints and cannot rule out transient mutation
followed by restoration. They do not independently attest the interpreter,
host, or GitHub Actions environment. The module does not issue identities,
grant authorization, or deploy software.

**CI evidence:** only a completed GitHub Actions run for the final code commit
may be described as verified. No CI PASS is implied by source submission.
