# PALACO-PP v114 — Factory Stream Delegate Continuity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Rationale

v113 checks that factory outputs retain the exact `TextTestRunner.stream` wrapper identity. In CPython's `unittest` this wrapper is mutable and holds an underlying `stream` delegate. Its identity can remain fixed while the delegate is replaced, silently redirecting diagnostic output.

## Change

- Capture a strong reference to the original runner stream wrapper and its underlying delegate immediately before the two inert factory probes.
- Reject missing delegates and unexpected instance-local `write`, `writeln`, or `flush` overrides.
- Recheck wrapper/delegate identity after the first factory invocation, after the second factory invocation, and after the dual verdict checks.
- Continue v113's check that both result objects share the checked runner wrapper and configuration.
- Five synthetic negative/positive regressions exercise authentic binding, delegate swap, writer shadowing and mutation in first/second factory calls.

## Security scope and limitations

These checks are local Python object-state continuity controls, not provenance of the underlying file descriptor, console, OS, CI worker or untrusted interpreter. Mutations of delegate internals or methods on its *class* are not proven safe. Transient changes restored between checkpoints can escape these checks. This change does not add cryptographic attestation, establish an independently trusted host, or grant any execution, enrollment, P.P.-number issuance, merge or deployment authority.

## Validation gate

Run exact-head GitHub Actions for the existing recovery draft matrix and independently review failures and test logs. Before exact-head checks finish: **CI UNCONFIRMED**. Keep DRAFT / HOLD / DENY throughout.
