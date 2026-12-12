# PALACO-PP v174 — Function Metadata Container Identity Continuity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v173 final commit `d45f4d7553275bd74252d6337bd00e906db8ba3f` completed GitHub Actions run 47986258832 SUCCESS, including Python 3.11 and 3.12 synthetic recovery checks and independent verification of two unsigned receipts. These checks do not authorize a release.

## Threat addressed

v168–v173 snapshots compare function defaults, keyword defaults, annotations and attached attributes by structure. An attacker can replace one of these containers with a different object of identical contents without changing function identity or code. v174 additionally pins the *exact Python object identity* of `__defaults__`, `__kwdefaults__`, `__annotations__` and the function attribute dictionary returned by `vars(fn)`. Structural checks remain required and are evaluated before identity checks.

The closure proof is retained in the final position of the function evidence tuple to preserve the existing v171/v172 proof-shape regressions. None of the captured functions is executed.

## Eight synthetic regressions

1. Unchanged metadata containers accepted.
2. Equal-content positional default tuple replacement detected.
3. Equal-content keyword-default dictionary replacement detected.
4. Equal-content annotation dictionary replacement detected.
5. Equal-content function attribute dictionary replacement detected.
6. Same replacement detected inside nested metadata.
7. Existing in-place mutation detection retained.
8. Existing closure-cell content mutation detection retained.

## Limits and governance

The additional identity checks detect replacement at the time of verification, not historical change-and-restore events. These snapshots are memory-local and are **not** cryptographic attestation or durable anti-rollback evidence. Other executable metadata and global bindings require independent review.

Only completed CI SUCCESS at the **exact final v174 commit**, with Python 3.11, Python 3.12 and independent unsigned-receipt-pair verification, permits a definitive v174 CI PASS statement. Unsigned receipts are not release permission.

**GO-13 DRAFT / HOLD / DENY.** No merge, registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
