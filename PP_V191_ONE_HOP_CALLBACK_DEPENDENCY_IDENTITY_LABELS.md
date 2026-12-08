# PALACO-PP v191 — One-Hop Callback Dependency Identity Label Continuity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v190 exact-final commit `8c74a1454d076eed87522780cf93f42d8bc83233` completed GitHub Actions run 48004402783 SUCCESS: synthetic security regressions on Python 3.11 and 3.12 and independent verification of two unsigned receipts all succeeded. This does not constitute authorization.

## New threat boundary

v187–v190 secure an exact Python function used through a referenced callback's global binding: its object and code identities, bounded execution-metadata contents and nested containers, and its own attribute dictionary. Yet `__name__`, `__qualname__`, `__module__`, and `__doc__` can change while those earlier checks remain satisfied. An altered label could be mistaken for an authentic provenance statement by operator-facing diagnostics.

v191 adds four bounded, structural identity-label proofs to the existing one-hop dependency metadata tuple, bringing its length from five to six:
`(frozen_execution_channels, nested_execution_identity_graphs, attribute_dict_identity, frozen_attribute_values, nested_attribute_identity_graph, four_identity_label_proofs)`.

Verification requires each current label to match its saved proof, alongside the v187–v190 code, defaults, annotations and attribute controls. The metadata freezer rejects unsupported labels without invoking any callback or user-defined comparison hooks. The earlier v190 regression checking proof length was updated from five to six without weakening its negative cases. The global binding entry remains eight fields as in v189.

## Eight synthetic regressions

1. Unchanged dependency labels accepted.
2. Altered `__name__` rejected.
3. Altered `__qualname__` rejected.
4. Altered `__module__` rejected.
5. Altered `__doc__` rejected inside nested metadata.
6. Unsupported label object rejected.
7. Truncated or forged label evidence rejected.
8. v190 nested attribute mutation protection retained.

## Scope and governance

These are in-process, point-in-time integrity comparisons, not durable cryptographic or historical attestations. Unchanged labels do not establish authentic provenance, and a change fully restored before verification can escape detection. Transitive dependency globals/closures and arbitrary mutable nonfunction globals remain outside this one-hop proof.

Only a completed GitHub Actions SUCCESS on the **exact final v191 commit**, including Python 3.11, Python 3.12, and independent verification of the two unsigned receipts, establishes a definitive v191 CI PASS.

**GO-13 DRAFT / HOLD / DENY.** No merge, registration, P.P.-number issuance, release, publication or production deployment without separate authorization and human review.
