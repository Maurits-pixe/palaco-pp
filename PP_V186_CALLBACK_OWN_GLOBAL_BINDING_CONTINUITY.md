# PALACO-PP v186 — Referenced Callback Own Global Binding Continuity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Historical v185 failure and remediation

The v185 final GitHub Actions workflow 47999867569 **FAILED** on both Python 3.11 and 3.12. The receipt verification failed consequentially. Inspection of the actual job logs identified a single faulty synthetic regression: `test_empty_closure_cell_fails_closed` attempted `del captured` before assigning the variable, causing `UnboundLocalError` before the intended security check. The fixture is repaired by assigning `captured = 185` before deleting the closed-over cell. The historical v185 workflow remains FAILED; successful successor CI is necessary before claiming repaired behavior.

## New threat boundary

v178–v185 protect a referencing function's global name bindings and the identity, code, execution metadata, attributes, public labels and closure content of a globally referenced callback. However, the callback's **own global namespace** can redirect names used by its code without changing any of those protected objects.

v186 adds a bounded, nonrecursive observation of the referenced callback's own `__globals__` mapping and names from its `__code__.co_names`. For each such name the proof binds whether the name is present and the exact identity of the referenced object; absence must remain absence. The proof is stored in the eighth field of the referenced callback metadata evidence tuple, following the closure proof. It enforces a maximum of 256 exact-string code names and rejects duplicate or malformed names and evidence.

The design **does not recursively freeze other global functions**: such traversal could loop on self-references and introduce unbounded runtime graph expansion. It also never executes the callback or calls user-defined equality/serialization hooks. Earlier callback code, defaults, annotations, attribute dictionary, labels and closure proofs remain required.

## Eight synthetic regressions

1. Unchanged callback global binding accepted.
2. Equal-content reference substitution rejected.
3. Deletion of a previously present callback global rejected.
4. Introduction of a previously absent callback global rejected.
5. Equal-content replacement rejected when the referencing function is nested in metadata.
6. Self-referential callback binding handled without recursion.
7. Forged or seven-field legacy callback metadata proof rejected.
8. Callback-name budget enforced fail-closed.

## Limitations

This is a current-state in-memory integrity check, not a cryptographic, durable historical or anti-rollback attestation. It does not recursively authenticate transitive callback dependencies, changes inside a referenced nonfunction global object's unchanged identity, builtins fallback, or dynamic `globals()` operations. A changed value fully restored before verification can escape detection.

Definitive PASS requires GitHub Actions SUCCESS on the **exact final v186 commit**, including Python 3.11, Python 3.12, and independent verification of two unsigned receipts.

**GO-13 DRAFT / HOLD / DENY.** No merge, registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
