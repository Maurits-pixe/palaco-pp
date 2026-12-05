# PALACO-PP v121 — Nested Container Identity & Alias Continuity (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

v120 exact-head GitHub Actions run 47370711894 completed SUCCESS: Python 3.11 and 3.12 regression jobs and the unsigned dual-receipt verification job. Passing synthetic checks does not grant authorization.

## New protection

v118–v120 compare bounded nested metadata structure, values and dictionary insertion order. Equal-content replacement of an existing nested dictionary or list could evade this structural comparison; so could splitting an originally aliased container into two equal but distinct copies.

v121 retains a strong reference to each exact built-in `dict`, `list` and `tuple` container at its structural path. It records every occurrence of shared references rather than deduplicating by `id`. It covers both audited `_WritelnDecorator` functions' attribute maps, annotation maps, positional defaults and keyword defaults, with a check after each of the two inert factory calls and the two verdicts. The v118 depth/node ceilings (8 and 256), cycle refusal and strict string dictionary keys apply to each snapshot.

## Five regressions

1. Authentic shared aliases accepted.
2. Equal-content nested list replacement rejected even if the prior value-only check accepts it.
3. Alias splitting rejected.
4. Equal-content nested keyword-default replacement rejected.
5. Equal-content replacement during the first factory call rejected.

## Security scope

The controls use strong in-process references, not naked integer object IDs, to resist accidental ID reuse. They do **not** prevent mutations temporarily made and restored between checkpoints, nor attest opaque objects, interpreter integrity, external stream endpoints, native I/O, OS state, CI host trust or cryptographic origin. These are synthetic security regressions, not release authority.

**GO-13 HOLD / DENY.** No merge, account registration, P.P.-number issuance, release, publication or deployment. Exact-final-head CI and independent human review are required.
