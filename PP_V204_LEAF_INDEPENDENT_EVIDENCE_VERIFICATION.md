# PP v204 — Independent Evidence Verification

DRAFT / HOLD / DENY. No issuance, merge or deployment.

Snapshot publication requires the existing recursive verifier and a separately implemented iterative verifier to accept the same evidence. The second path checks exact function/code/namespace identities, effective global and builtin references, shallow and nested evidence, cycles, maximum depth 8 and aggregate 256 entries. Five regression methods cover valid evidence, mutation, malformed shallow evidence, primary false acceptance and secondary rejection.

Independence is algorithmic only: both paths share a process, live objects and proof format. No external attestation, cryptographic authenticity or atomicity is established. The second path gates snapshot construction, not every subsequent standalone primary verification. CI must be checked against the exact final commit.
