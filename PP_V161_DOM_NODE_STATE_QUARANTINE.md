# PALACO-PP v161 — DOM Node State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v160 GitHub Actions run 47759651106 completed SUCCESS on exact final SHA `d9c561c3f14f1889c603d78107376f7272538441`. Its Python 3.11 and 3.12 synthetic recovery checks and independent verification of both unsigned receipts succeeded. CI does not authorize identity, P.P.-number issuance, release or production.

## New protection

The bounded factory metadata snapshot rejects standard-library `xml.dom.minidom.Node` objects and all subclasses, including `Document`, `Element`, `Text`, `Attr`, and `Comment`. Document roots, child nodes, element attributes, text data, and ownership relationships can change without altering a DOM node's Python object identity; an opaque identity-only snapshot is not sufficient evidence of immutable metadata.

The guard uses `type(item)` with `issubclass`; the verifier does not traverse, serialize, parse, compare or access metadata-supplied DOM instance attributes. Nested metadata receives the same quarantine. The existing `xml.etree.ElementTree` quarantine from v155 remains intact.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. DOM Document rejected before and after appending a root element.
3. DOM Element rejected before and after mutating an attribute.
4. DOM Text rejected before and after mutating its data.
5. DOM Attr and Comment nodes rejected when nested.
6. Hostile Element subclass rejected without invoking serialization or representation hooks.
7. Injected DOM Document during the first result factory probe fails closed.

Tests use only synthetic, in-memory DOM structures. They do not parse external XML, read files, access network resources, or alter accounts or P.P. records.

## Scope, CI and release boundary

This finite runtime-family quarantine is not universal attestation of arbitrary custom DOM wrappers or an uncompromised interpreter. Other opaque identity-fallback paths remain subject to review. Only a completed GitHub Actions SUCCESS for the exact final commit, covering both Python regression jobs and independent unsigned receipt-pair verification, permits a CI PASS claim. Unsigned receipts do not provide authorization.

Maintain **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
