# PALACO-PP v112 — Dual-Probe Attribute Value and Identity Continuity (DRAFT)

**Development GO · Authorization HOLD / DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Security change

v111 pinned each inert `TrackingTextTestResult` probe's set of instance attribute names during the two trusted verdict checks. v112 additionally captures **every non-journal instance attribute's original type and value/identity** before either verdict. Exact built-in scalar types (`bool`, `int`, `float`, `str`, `bytes` and `NoneType`) must preserve their types and values; all other non-journal attributes must preserve their original object identity. These references are retained across both checks, and **both result objects are reverified after each verdict**.

The existing 12 evidence-journal identity and emptiness checks, four standard flags, `testsRun == 0`, original attribute-name sets and pinned callback protections remain active. This detects otherwise quiet changes to `verbosity`, `descriptions` and result output-stream bindings, without invoking equality comparisons on arbitrary mutable runtime objects.

## Five regressions
1. Clean independent probes preserve expected attribute values and identities.
2. First verdict modifying its own numeric verbosity is denied.
3. First verdict modifying the second probe's descriptions flag is denied.
4. Second verdict replacing the first probe's stream reference is denied.
5. Second verdict changing its own verbosity attribute type is denied.

## Limitations
Non-scalar objects are pinned by **identity**, not by deep structure; in-place mutations to an opaque object cannot be ruled out by this control alone. These checks are in-process and checkpoint-based, not independent interpreter, host OS, GitHub Actions runner or out-of-process attestation. Changes restored before a checkpoint may evade detection. Green synthetic CI never grants identity registration, P.P.-number issuance, release, merge, or deployment rights.
