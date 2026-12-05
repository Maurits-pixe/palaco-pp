# PALACO-PP v152 — Configuration State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Predecessor verification boundary

At the start of v152, the v149 final GitHub Actions run 47498101262 was CANCELLED and the v151 final run 47498688231 was QUEUED. The latest confirmed final-commit SUCCESS remained v146, run 47497127285 on commit `8f818d7430ea4625e174a4cffb6bfb963deff08c`. Do not treat cancelled or queued workflows as passing evidence.

## New protection

The bounded factory metadata snapshot rejects these mutable configuration object class families and their subclasses:

- `configparser.RawConfigParser`, covering `ConfigParser` and parser subclasses, with mutable option maps, interpolation and defaults.
- `configparser.SectionProxy`, which exposes mutable parser-backed configuration values.
- `argparse.Namespace`, with mutable parsed argument attributes.
- `argparse.ArgumentParser`, with mutable options, action registries and parse behavior.

Classification uses `type(item)` with `issubclass`; the verifier does not parse arguments, resolve interpolation, access section values, read configuration files, perform argument matching, or invoke metadata-supplied parser hooks. The guard applies at supported nested metadata depths. Exact supported scalar and container snapshots are unaffected.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. ConfigParser rejected before and after new section and option mutations.
3. RawConfigParser and subclass rejected when nested.
4. SectionProxy rejected without reading its values during verification.
5. Namespace rejected before and after attribute mutation.
6. ArgumentParser subclass rejected without calling custom parse or representation hooks.
7. Injected Namespace during the first result factory probe fails closed.

Tests use only synthetic, in-memory configuration objects. No external files, deployment state, account records, or P.P. registry is changed.

## Security scope and limitations

This finite runtime-family quarantine is not a universal proof of arbitrary custom object immutability or of an uncompromised host. Other opaque identity-fallback paths remain to be reviewed; transient mutations reverted between checkpoints can remain undetected. The CI receipts remain unsigned and do not provide authorization.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic recovery checks and independent unsigned receipt-pair verification followed by independent human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
