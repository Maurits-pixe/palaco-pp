# PALACO-PP v135 — Descriptor Metadata Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v134 GitHub Actions run 47488900472 completed SUCCESS on exact commit `f713f927ebe81dca7455d283c9d445bdff843515`, including Python 3.11, Python 3.12 and unsigned receipt-pair verification. Synthetic CI does not authorize identity or P.P.-number issuance.

## New protection

The bounded factory metadata snapshot now refuses these descriptor families:

- `property`, `staticmethod`, `classmethod` and their subclasses;
- `functools.cached_property` and `functools.singledispatchmethod` and their subclasses;
- exact built-in `types.GetSetDescriptorType`, `types.MemberDescriptorType`, `types.MethodDescriptorType`, and `types.WrapperDescriptorType`.

Descriptors can contain mutable dispatch registries, wrapped functions, or state tied to external instances. Retaining descriptor identity alone is not evidence that such state is unchanged. The quarantine uses `type(item)` with `issubclass` for selected descriptor families, and exact-type checks for C-level descriptor types. It never invokes a metadata object's `__get__`, `__set__`, `__set_name__`, getter, cached-property function, or singledispatch callback. The check applies at all visited depths of the bounded metadata snapshot.

## Seven regression tests

1. Supported exact built-in metadata still snapshots and verifies.
2. Property descriptors and property subclasses fail closed when nested.
3. Staticmethod and classmethod descriptors fail closed.
4. Cached-property descriptors fail closed without running the getter.
5. Singledispatchmethod descriptors fail closed without dispatch.
6. Built-in method, wrapper, slot-member and getset descriptors fail closed.
7. Injecting a property during the first result factory probe fails closed.

## Security scope and limitations

This finite type-based guard does not attest arbitrary custom descriptor implementations, opaque user-defined objects, native extensions, or changes performed and fully reverted between checkpoints. Existing unsigned CI receipts do not grant any release authority.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic recovery checks and independent unsigned receipt-pair verification, followed by independent human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
