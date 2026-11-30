# PALACO-PP v74 — TextTestRunner Configuration Integrity (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## New guard
The strict synthetic CI runner now checks its concrete `unittest.TextTestRunner` instance before and after executing the registered security suites. The result collector must be exactly `TrackingTextTestResult`, verbosity must be the integer 2, and `failfast`, `buffer`, and `tb_locals` must all be false. Unreviewed runner subclasses are refused.

This closes a configuration-substitution path that could bypass the expected result callback and lifecycle tracking. Any discrepancy returns nonzero with HOLD / DENY before the runner publishes the synthetic success marker.

## Five regression tests
1. Standard runner configuration is accepted.
2. A substituted result collector is denied.
3. Invalid runner execution flags are denied.
4. A nonstandard runner subclass is denied.
5. A result collector changed during runner execution is denied.

## Limits
These checks are performed at explicit checkpoints, not continuously; temporary changes restored between checks cannot be ruled out. The Python interpreter, CI host, and OS are not independently attested. Even fully passing CI does not grant identity, issuance, deployment, or merge authorization. The release boundary remains HOLD / DENY / NOT_AUTHORIZED / BLOCKED.
