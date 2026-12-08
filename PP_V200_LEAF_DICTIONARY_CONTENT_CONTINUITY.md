# PP v200 — Dictionary Content Continuity

DRAFT / HOLD / DENY. No issuance, merge or deployment.

Exact dictionaries in effective leaf global or builtin bindings now retain ordered direct key/value identity pairs. Verification rejects insertion, deletion, replacement, reordering and malformed pairs without invoking key equality. Lists and dictionaries share a cumulative budget of 256 direct entries per leaf function. Eight new regression methods cover unchanged state, insertion, deletion, equal value replacement, ordering, key identity, shared budget and malformed evidence.

Scope: shallow identity evidence only. Nested mutation, subclass state, atomicity and cryptographic provenance are not established. CI must be checked against the exact final commit.
