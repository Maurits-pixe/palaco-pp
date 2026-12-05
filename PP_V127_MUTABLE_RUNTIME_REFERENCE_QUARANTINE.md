# PALACO-PP v127 — Mutable Runtime Reference Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

v126 exact-head GitHub Actions run 47450692849 completed SUCCESS for the Python 3.11 and 3.12 synthetic recovery checks and the unsigned dual-receipt verification job. Passing synthetic checks does not grant authorization.

## New protection

Through v126, selected mutable standard-library holders and memory streams were refused as opaque metadata. A remaining in-process integrity blind spot concerned runtime references: a module's namespace or a closure cell's content can change without changing its identity, while a weak reference or proxy can lose or change effective availability while retaining the reference object's identity.

v127 quarantines these **exact standard-library runtime types**, at every visited depth of the bounded metadata snapshot:

- `types.ModuleType` — mutable module namespace.
- `types.CellType` — mutable closure cell contents.
- `weakref.ReferenceType` — weak target may disappear independently.
- `weakref.ProxyType` and `weakref.CallableProxyType` — target lifecycle and proxied behavior are not attested by the outer object reference.

The type check is performed without invoking module attributes, closure cell contents, weak-reference targets or proxy methods. Previously supported built-in metadata and previous protections remain unchanged. The ordinary output stream of `unittest.TextTestRunner` is unaffected; only its controlled function metadata is inspected for these types.

## Five regressions

1. Supported exact built-in nested metadata accepted.
2. Modules and closure cells rejected.
3. Live weak references and proxies rejected.
4. Nested callable weak proxy rejected.
5. The first factory probe injecting a module into method attributes rejected.

## Security scope

The quarantine enumerates exact types and is not universal proof of arbitrary custom mutable objects. The verifier is checkpoint-based within one Python interpreter and cannot independently attest native I/O, host compromise, opaque object internals or changes restored between checkpoints. Neither PASS tests nor GitHub Actions alone grant account or issuance authority.

## Release gate

Require exact-final-commit CI for Python 3.11, Python 3.12 and the unsigned receipt gate, plus independent human review. Keep **GO-13 HOLD / DENY**: no merge, registration, P.P.-number issuance, release, publication or deployment.
