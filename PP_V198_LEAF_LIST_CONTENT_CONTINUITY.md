# PP v198 — Leaf List Content Continuity

DRAFT / HOLD / DENY. No issuance, merge or deployment.

For exact built-in lists referenced by leaf globals or effective builtins, capture the ordered direct element identities in a tuple. Verify length, order and identity without invoking element equality. A cumulative budget of 256 list elements per leaf function bounds the recorded evidence. Six regression methods cover unchanged lists, insertion, nested element replacement, fallback reordering, budget rejection and malformed proofs.

Scope: shallow list evidence only. Internal mutation within retained elements, non-list mutable objects, subclasses and atomicity are not established. CI must be checked against the exact final commit.
