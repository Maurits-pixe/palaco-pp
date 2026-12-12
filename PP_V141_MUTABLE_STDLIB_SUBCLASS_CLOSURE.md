# PALACO-PP v141 — Mutable Standard-Library Subclass Closure (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v140 GitHub Actions run 47492339598 completed SUCCESS on exact commit `33931a4105130be960697536e7921569f6fe305c`. Both Python 3.11 and 3.12 synthetic recovery checks and the unsigned dual-receipt verification job passed. This is not authorization.

## New protection

The bounded factory metadata snapshot already rejected many **exact** mutable standard-library object types. However, subclasses of some types were still treated as opaque references and checked by identity only. Those subclasses can retain changing content and state while object identity stays unchanged.

v141 closes this gap by refusing instances of these known mutable class families **and all their subclasses**:

- `collections.defaultdict`, `collections.OrderedDict`, `collections.Counter`
- `collections.UserDict`, `collections.UserList`, `collections.ChainMap`, `collections.UserString`
- `types.ModuleType`, `types.SimpleNamespace`
- `weakref.ReferenceType`

Classification relies on `type(item)` with `issubclass` against built-in or standard-library base classes. It does not iterate metadata-supplied values, access their instance attributes, dereference weak targets, invoke overridden equality or representation methods, or run callbacks. All supported metadata depths use this quarantine.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still freezes and verifies.
2. Subclasses of defaultdict, OrderedDict and Counter fail closed.
3. Subclasses of UserDict, UserList, ChainMap and UserString fail closed.
4. Subclasses of ModuleType and SimpleNamespace fail closed when nested.
5. A weak-reference subclass fails closed without dereferencing in the snapshot.
6. A hostile UserList subclass is rejected without invoking iterator, equality or repr hooks.
7. Injecting a ModuleType subclass during the first result factory probe fails closed.

## Security scope and limitations

This specific closure does not prove that arbitrary opaque custom objects are immutable; other identity-based fallback paths remain and must be reviewed independently. In-process snapshots cannot detect all transient changes reverted before verification. CI receipts are unsigned and do not confer release authority.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic recovery checks and unsigned receipt-pair verification plus independent human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
