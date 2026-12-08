# PP v201 — Nested Container Integrity

DRAFT / HOLD / DENY. No issuance, merge or deployment.

Exact list, dict and tuple containers reachable through effective leaf bindings are checked recursively along list/tuple elements and dictionary values. Dictionary keys retain direct identity checks; key internals and opaque object state are outside scope. The nested evidence has a shared 256-entry budget across leaf bindings and maximum container depth 8 (root depth 0). Cycles are rejected. Historical shallow checks remain in place. Seven new regression methods cover unchanged state, nested list and dictionary mutations, cycles, depth, resource limits and missing evidence.

Scope: in-process identity snapshots, not atomic execution or cryptographic provenance. Concurrent mutation detection is incomplete. CI must be checked against the exact final commit.
