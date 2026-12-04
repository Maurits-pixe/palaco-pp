# PALACO-PP v115 — Nested Stream Dispatch Integrity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Motivation

v114 pins both the `TextTestRunner.stream` wrapper and the delegate stored in `wrapper.stream`. Those stable references do not prevent changed dispatch through `write`, `writeln`, or `flush`.

## Controls

- Capture class-level writer descriptors for the wrapper's `write` and `writeln` and the delegate's `write` and `flush` without executing properties (via `inspect.getattr_static`).
- Require unchanged concrete wrapper/delegate classes and descriptor identities after factory call one, after call two and after the two inert-result verdict checks.
- Refuse instance-local writer overrides on wrapper or delegate. Types without `__dict__` are permitted if static class writer descriptors are available.
- Continue v114 stream delegate continuity and v113 result configuration binding.

## Five regressions

1. Unmodified standard runner nested stream writer binding accepted.
2. Delegate instance writer shadow denied.
3. Delegate class writer rebind denied.
4. Wrapper class `writeln` rebind denied.
5. Factory first-call writer shadow fails closed.

## Limits

All controls are checkpoint-based and in-process. Restored-between-checkpoint mutations, mutations of arbitrary stream internals, descriptor objects whose internal behavior mutates, foreign I/O endpoints, compromised Python runtime and OS-level redirections are not independently detected or attested. Snapshots are not cryptographically signed. No authority to merge, issue identities or P.P. numbers, register accounts, deploy or publish.

## Verification

Require exact-commit GitHub Actions success and independent human review. Keep production **HOLD / DENY** regardless of a green synthetic test run.
