# PALACO-PP v185 — Global Callback Closure Captured-State Continuity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v184 exact final commit `cef14127bb71e2a97f47319a19e52edf5d5f0688` completed GitHub Actions run 47999437230 SUCCESS, covering Python 3.11, Python 3.12 and independent checks of two unsigned receipts. No authorization results from CI success.

## Threat addressed

v179–v184 secure the identity and execution metadata of a referenced global function, including code, defaults, annotations, custom attributes and public identity labels. But the referenced callback can close over mutable data, and those closure values may be rebound or modified without changing any of the previously pinned attributes.

v185 adds a bounded, per-cell proof of a referenced global callback's closure. Each proof entry binds the ordered free variable name, the exact cell object, a frozen snapshot of the captured contents, the captured object's exact identity, and a nested container-identity graph. Verification reuses the established v175/v176 closure validator to check cell cardinality, free-variable order, distinct cell identities, content structure and nested container identity without invoking the referenced callback.

The global callback metadata proof is extended to seven fields, with the closure proof last. Existing v183/v184 regressions that inspect proof arity have been updated from six to seven; the negative tests remain fail-closed. Empty closure cells, cyclic or unsupported captured metadata and oversized structures are rejected.

## Eight synthetic regressions

1. Unchanged captured callback state is accepted.
2. Rebinding to an equal-content new captured list is rejected.
3. In-place captured list mutations are rejected.
4. Substitution of an equal-content nested captured container is rejected.
5. The same mutation is rejected when the referencing function is nested in metadata.
6. Callbacks with no closure remain supported.
7. Forged or truncated callback closure proof is rejected.
8. An empty captured callback closure cell fails closed.

## Security limits and governance

These are current-state in-memory integrity proofs, not cryptographic, durable historical or anti-rollback attestations. They do not prove the absence of temporary change-and-restore and do not recursively authenticate all transitive callable dependencies, dynamic name lookup or arbitrary external mutable state. The bounded metadata freezer may reject callbacks with unsupported closure state.

A definitive v185 CI PASS requires GitHub Actions SUCCESS on the **exact final v185 commit**, including Python 3.11, Python 3.12 and independent verification of two unsigned receipts.

**GO-13 DRAFT / HOLD / DENY.** No merge, registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
