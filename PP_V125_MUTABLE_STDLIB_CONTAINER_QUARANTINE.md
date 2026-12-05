# PALACO-PP v125 — Mutable Standard-Library Container Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

v124 exact-head GitHub Actions run 47379001563 completed SUCCESS for the Python 3.11 and 3.12 synthetic recovery checks and the unsigned dual-receipt verification job. Passing synthetic checks does not grant authorization.

## New protection

Through v124, exact built-in `dict`, `list`, `tuple`, `bytearray` and numeric metadata were covered, with explicit rejection of `set`, `frozenset` and `memoryview`. Some mutable Python standard-library containers and proxies were still treated as opaque metadata, where identity-only checking could miss internal changes.

v125 refuses the following **exact standard-library types** when encountered at any depth in the bounded metadata snapshot:

- `collections.deque`, `collections.defaultdict`, `collections.OrderedDict`, `collections.Counter`
- `collections.UserDict`, `collections.UserList`
- `types.MappingProxyType` (which can reflect changes to its backing mapping)
- `array.array` (a mutable binary buffer)

The check compares exact types and rejects them before any iteration or equality evaluation. Supported built-in ordered metadata and the previous 8-level / 256-node traversal bounds remain unchanged. Both audited wrapper methods are checked before execution, between the inert factory probes, and after the synthetic verdicts.

## Five regressions

1. Supported exact built-in metadata is accepted.
2. `deque` and `array.array` are rejected.
3. `MappingProxyType`, `defaultdict`, `OrderedDict`, and `Counter` are rejected.
4. Nested `UserDict` and `UserList` are rejected.
5. The first factory probe injecting a `deque` fails closed.

## Limits

Only enumerated exact standard-library types are quarantined. Other mutable custom types or subclasses can remain opaque and are not proven safe. Changes restored between checkpoints, compromised Python runtime, native I/O and external endpoint manipulation remain outside this in-process control. It does not cryptographically attest the runner or issuance.

**GO-13 HOLD / DENY.** No merge, registration, P.P.-number issuance, release, deployment or publication. Exact-final-head CI and separate human review are required.
