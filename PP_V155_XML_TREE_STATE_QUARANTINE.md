# PALACO-PP v155 — XML Tree State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v154 GitHub Actions run 47505283379 completed SUCCESS on exact commit `e33b91194bb43185e2bd641fb0db350d69c0bf97`. The two Python 3.11/3.12 synthetic recovery checks and independent unsigned-receipt verification all passed. This does not authorize identity, P.P.-number issuance, release or production.

## New protection

The bounded factory metadata snapshot rejects instances of `xml.etree.ElementTree.Element` and `xml.etree.ElementTree.ElementTree`, including subclasses, before the opaque identity fallback.

An XML element or tree retains its object identity when attributes, text, child ordering, children or document roots are mutated. Class-only classification using `type(item)` with `issubclass` rejects these mutable objects without invoking any instance-defined methods.

No XML iteration, parsing, serialization, custom representation hooks, `getroot`, or traversal is performed by the metadata snapshot. Supported nested metadata is covered. Exactly supported primitive and container metadata remains accepted.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. Element rejected before and after modifying an attribute.
3. Nested Element rejected before and after adding a child.
4. ElementTree rejected before and after replacing the root.
5. Element subclass rejected without iteration or repr hooks.
6. ElementTree subclass rejected without root or traversal hooks.
7. Injected XML Element during the first result factory probe fails closed.

All new tests use in-memory synthetic XML objects. No file, network, account or P.P. registry operations are performed.

## Limitations and CI requirements

This is a finite runtime-family quarantine, not universal attestation of arbitrary custom XML wrappers or an uncompromised interpreter. Other opaque identity-only fallback paths require independent review. An exact-final-commit PASS must include Python 3.11 and 3.12 synthetic security checks and independent receipt-pair verification; unsigned receipts are not authorization.

## Release boundary

Maintain **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
