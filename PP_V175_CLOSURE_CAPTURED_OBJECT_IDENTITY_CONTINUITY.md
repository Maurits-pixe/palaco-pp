# PALACO-PP v175 — Closure Captured Object Identity Continuity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Predecessor audit and v174 regression repair

The v173 final commit `d45f4d7553275bd74252d6337bd00e906db8ba3f` completed GitHub Actions run 47986258832 SUCCESS. The v174 final workflow run **47986576722 FAILED** on both Python 3.11 and 3.12. An inspection of actual GitHub job logs identified a single failing regression test: `test_equal_content_positional_defaults_replacement_rejected`, where the test compiler reused the tuple constant. The fixture was corrected in the preceding commit by explicitly constructing a distinct tuple and asserting `is not`. Until fresh exact-commit CI succeeds, v174 or v175 must not be reported PASS.

## Threat addressed

v171-v172 bound closure cell identity, freevar ordering and frozen contents. A closure cell may instead be rebound to a *different object with identical structural content*, escaping structural checks without modifying code, defaults or annotations.

v175 retains each exact captured object identity beside its bounded structural proof. Each entry is `(freevar_name, cell_identity, frozen_cell_contents, original_captured_object)`. Verification requires both `is` identity agreement and structural consistency. This is a local in-memory snapshot, not cryptographic or persistent history. No captured function or custom comparison hook is invoked.

## Eight synthetic regressions

1. Unchanged captured container accepted.
2. Equal-content list rebinding detected.
3. Equal-content dictionary rebinding detected.
4. Same replacement detected in nested function metadata.
5. Forged captured-object identity component rejected.
6. Incomplete legacy closure entry rejected.
7. Existing in-place mutation detection retained.
8. Two distinct captured cells remain supported.

## Limitations and authorization boundary

Content identity comparison does not expose a change-and-restore event, nor distinguish values where Python intentionally reuses the identical immutable object. It does not cover mutable referenced global namespace values. Unknown or unsupported metadata continues to fail closed. Success requires completed CI on the **exact final v175 commit**, including Python 3.11, Python 3.12, and independent verification of two unsigned receipts.

**GO-13 DRAFT / HOLD / DENY.** No merge, registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
