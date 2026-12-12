# PALACO-PP v184 — Global Callback Identity Label Continuity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v183 exact-final commit `ade71084f05c71b378ac4234fd47b9f221244e94` completed GitHub Actions run 47999015249 SUCCESS: synthetic security regressions on Python 3.11 and 3.12 and independent verification of two unsigned receipts all succeeded. This does not constitute a release authorization.

## New security boundary

v179–v183 check a global callback's function and code identity, defaults and annotations, nested metadata structures, and custom attribute dictionary. Yet `__name__`, `__qualname__`, `__module__`, or `__doc__` can change while those checks remain satisfied. Such labels may be used for diagnostics, provenance claims, or operator review.

v184 takes bounded structural snapshots of all four labels of each referenced exact Python callback. A label's changed value, unsupported custom object or malformed evidence fails closed. Existing code, global bindings, defaults, annotations and custom attribute checks remain mandatory. No referenced callback is executed and the metadata freezer does not call arbitrary comparison hooks.

The global callback metadata proof is now a six-field tuple `(execution_snapshots, execution_identity_graphs, attribute_dict_identity, attribute_value_snapshot, attribute_identity_graph, four_label_proofs)`. The pre-existing v183 regression's expected proof arity was updated from five to six in the same commit as the v184 tests; this is a test-schema update, not a bypass.

## Eight synthetic regressions

1. Unchanged callback identity labels accepted.
2. Changed `__name__` rejected.
3. Changed `__qualname__` rejected.
4. Changed `__module__` rejected.
5. Changed `__doc__` rejected.
6. Label replacement in a nested function metadata structure rejected.
7. Unsupported label object rejected without invoking it.
8. Forged or legacy five-field label proof rejected.

## Limitations and governance

These are in-process point-in-time comparisons, not durable cryptographic attestations, and cannot detect a change that is fully restored before verification. A preserved label does not prove that the claimed module provenance is authentic. Mutable global nonfunction object state and transitive callback dependencies remain outside this specific extension.

A definitive v184 CI PASS requires GitHub Actions SUCCESS on the **exact final v184 commit** for Python 3.11, Python 3.12, and independent verification of both unsigned receipts.

**GO-13 DRAFT / HOLD / DENY.** No merge, registration, P.P.-number issuance, release, publication or production deployment without separate authorization and human review.
