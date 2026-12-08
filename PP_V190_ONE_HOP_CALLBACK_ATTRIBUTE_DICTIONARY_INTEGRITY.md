# PALACO-PP v190 — One-Hop Callback Dependency Attribute Dictionary Integrity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v189 exact-final commit `70bc78d85d6647c0202a3bbed39899c3a2309b90` completed GitHub Actions run 48001778673 SUCCESS. Python 3.11, Python 3.12 and independent verification of two unsigned receipts all succeeded. This does not authorize issuance, merge or deployment.

## Threat addressed

v187–v189 check the object and code identities and bounded execution-metadata contents of exact Python functions used through a callback's global bindings. A one-hop function can nevertheless change its **own attribute dictionary** while retaining its code, positional defaults, keyword-only defaults and annotations. Function attributes can carry relevant configuration and metadata.

v190 expands the existing one-hop dependency metadata proof with:
- The exact dictionary returned by `vars(dependency)`.
- A bounded, structural snapshot of the dictionary's contents.
- A bounded nested identity graph for exact built-in `dict`, `list` and `tuple` objects.

All three requirements are independently verified, in addition to the prior v187–v189 code and metadata checks. The one-hop metadata proof now contains five parts:
`(frozen_execution_channels, nested_execution_identity_graphs, attribute_dict_identity, frozen_attribute_values, nested_attribute_identity_graph)`.

Verification remains nonrecursive with respect to the dependency's own globals and calls no referenced function or custom comparison hook. Unsupported types, excessive recursion and cycles fail closed.

## Eight synthetic regressions

1. Unchanged one-hop dependency attributes accepted.
2. Newly added attribute rejected.
3. Removed attribute rejected.
4. Substitution of an equal-content attribute dictionary rejected.
5. Equal-content nested container replacement rejected.
6. In-place nested attribute mutation inside a containing metadata payload rejected.
7. Unsupported opaque attribute payload fails closed.
8. Legacy/truncated and forged attribute proofs rejected.

## Scope, evidence and governance

The protection concerns current in-memory state, not cryptographic or historical attestation. Changes fully restored before verification might escape detection. Deep dependencies, indirect module attributes and in-place mutation of unrelated nonfunction global objects are out of scope. The one-hop limit is preserved to prevent uncontrolled traversal.

Only a completed GitHub Actions SUCCESS on the **exact final v190 commit**, including Python 3.11, Python 3.12, and independent verification of two unsigned receipts, permits a definitive v190 CI PASS statement.

**GO-13 DRAFT / HOLD / DENY.** No merge, registration, P.P.-number issuance, release, publication or production deployment without separate authorization and human review.
