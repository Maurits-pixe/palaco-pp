# PALACO-PP v187 — One-Hop Callback Global Function Code Identity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v186 exact-final commit `fbd22418973c648326f7b028d224feca4a8eb259` completed GitHub Actions run 48000432969 SUCCESS. Synthetic security regression jobs on Python 3.11 and 3.12 and independent verification of two unsigned receipts all succeeded. The earlier v185 final workflow remains historically FAILED despite the repair validated in v186.

## Threat addressed

v186 binds a globally referenced callback's **own global names** by mapping identity, binding presence and bound object identity. A global function referenced by that callback can nonetheless mutate its `__code__` attribute in place, retaining the same object identity while changing execution behavior.

v187 adds a **single-hop code object identity proof** to each v186 callback-global binding entry. Each entry is `(name, present, object, code_object_or_none)`. For an exact `types.FunctionType` global target, verification requires the bound function's current code object to be identical to its snapshotted code. For nonfunction targets the extra field must be `None`. Absent names must remain absent. The global namespace mapping itself must remain the exact original object. Code names remain capped at 256 exact strings; malformed proofs are rejected.

The check does not traverse dependencies recursively or execute any referenced function. Self-referential global function bindings are supported without recursion. v179–v186 identity, metadata, closure and global binding checks remain required.

## Eight synthetic regressions

1. Unchanged callback-global function code accepted.
2. In-place code replacement of callback-global function rejected.
3. Equal-behavior but distinct function code replacement rejected.
4. The same mutation rejected when the referencing function is nested inside metadata.
5. Nonfunction callback-global binding remains supported.
6. Existing object binding substitution remains rejected.
7. Forged or legacy three-field callback-global proofs rejected.
8. Self-referential callback-global function remains bounded and accepted.

## Scope and limitations

One-hop code identity does not protect the transitive function's defaults, annotations, closure, own globals or custom attributes. Mutable nonfunction global values with unchanged object identity are also out of scope. Point-in-time in-memory snapshots do not prove historical continuity, are not cryptographic attestations, and cannot detect a change fully restored before verification.

A definitive v187 CI PASS requires a completed GitHub Actions SUCCESS on the **exact final v187 commit**, including Python 3.11 and Python 3.12 synthetic security checks and independent verification of two unsigned receipts.

**GO-13 DRAFT / HOLD / DENY.** No merge, registration, P.P.-number issuance, release, publication or production deployment without separate authorization and human review.
