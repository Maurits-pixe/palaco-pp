# PALACO-PP v189 — One-Hop Callback Dependency Nested Metadata Integrity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Predecessor verification

The v187 exact-final GitHub Actions run 48001087268 finished CANCELLED and therefore cannot be reported as a PASS. At v189 construction start, v188 exact-final workflow 48001399658 was not complete: Python 3.11 and Python 3.12 synthetic security checks had SUCCESS, while unsigned receipt verification was still queued. A definitive v188 PASS requires completion of the exact-final workflow.

## Threat addressed

v187 pinned the code-object identity of an exact Python function used through a callback's own global bindings, and v188 pinned the top-level identities of that function's `__defaults__`, `__kwdefaults__` and `__annotations__` containers. However, each such unchanged container may be modified in place or have one of its nested containers replaced by an equal-content new object.

v189 adds bounded **structural snapshots and nested container-identity graphs** for all three execution-metadata channels of an exact one-hop global function dependency. This proof is kept in an additional eighth field of each callback-global binding entry:
`(global_name, present, original_object, original_code, defaults, kwdefaults, annotations, (frozen_channels, identity_graphs))`.

The verifier retains the exact global namespace, name presence, referenced object identity, code object identity and top-level container identity constraints. It then requires both the frozen values and the original nested list/dict/tuple identities at every supported path. It does not recursively follow the dependent function's own globals or execute referenced functions. The existing metadata freezer and graph checker enforce depth and node limits and reject cycles/unsupported metadata.

## Eight synthetic regressions

1. Unchanged nested defaults, keyword defaults and annotations accepted.
2. In-place positional-default mutation rejected.
3. Equal-content nested list substitution rejected.
4. Equal-content nested keyword-default dictionary substitution rejected.
5. Nested annotation mutation rejected inside a containing metadata payload.
6. Forged or seven-field legacy one-hop binding proof rejected.
7. Cyclic metadata fails closed.
8. Nonfunction callback-global binding remains supported.

The two earlier v187/v188 tests that explicitly assert global binding proof arity are updated from seven to eight while retaining their negative security assertions.

## Limitations and governance

v189 operates on current in-memory state, not a durable cryptographic attestation or historical event log. It cannot prove the absence of a change-and-restore sequence between verification points. Transitive dependency globals/closures and mutable nonfunction global values outside this one-hop metadata boundary remain unverified.

Definitive PASS requires GitHub Actions SUCCESS on the **exact final v189 commit**, including Python 3.11, Python 3.12 and independent verification of two unsigned receipts.

**GO-13 DRAFT / HOLD / DENY.** No merge, registration, P.P.-number issuance, release, publication or production deployment without separate authorization and human review.
