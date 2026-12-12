# PP v195 — Leaf Builtins Fallback Continuity

DRAFT / HOLD / DENY. No issuance, merge or deployment.

Bind the exact function's effective __builtins__ dictionary, not the potentially reassigned global __builtins__ label. For up to 256 co_names, preserve global presence and identity and, only when not shadowed, builtin presence and identity. Reject legacy or malformed proof layouts. Seven synthetic regression methods cover unchanged fallback, insertion, deletion, equal-content replacement, shadowing, effective namespace retention, and invalid evidence.

Limitations: conservative co_names inspection includes attribute names; no callback execution or recursive traversal; no proof of internal object mutation, atomicity or production authorization. CI must be checked at the exact final commit.
