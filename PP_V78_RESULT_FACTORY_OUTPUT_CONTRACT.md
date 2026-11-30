# PALACO-PP v78 — Result Factory Output Contract (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Security change
Before the strict synthetic CI runner executes its selected suites, it now calls `TextTestRunner._makeResult()` once as an inert probe. The returned object must be the exact `TrackingTextTestResult` class, retain the pinned nine lifecycle/outcome callbacks without instance shadowing, report an initial test count of zero, and expose seven initially empty concrete list-based evidence journals. If the factory produces a different collector or polluted evidence container, the runner fails closed before executing the test suites.

This output-contract check complements v74's runner configuration, v75's instance-method shadow guard, v76's class-level factory function/code snapshot, and v77's factory execution parameter checks.

## Regression coverage
1. The standard result factory produces an accepted empty tracker.
2. An untracked `unittest.TestResult` is rejected.
3. A factory with pre-populated evidence is rejected.
4. A factory returning non-list evidence is rejected.
5. The strict CI runner refuses a poisoned factory output with an explicit HOLD / DENY marker.

## Limitations
The probe is a runtime contract check, not independent interpreter or environment attestation. It does not exclude temporary mutation restored between checkpoints and does not formally prove that later factory calls produce identical objects. It executes no test cases and grants no authorization. No merge, production deployment, identity issuance or P.P.-number issuance is permitted.
