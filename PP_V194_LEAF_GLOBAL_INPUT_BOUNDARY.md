# PP v194 — Leaf Global Binding Integrity Guard

DRAFT / HOLD / DENY. No issuance or production authorization.

The snapshot rejects non-exact Python functions with ValueError before reading attributes. The verifier returns False for the same invalid input, including objects with hostile attribute hooks. Exact functions retain v193 namespace reference checks. Three regression methods cover invalid snapshot inputs, invalid verifier inputs and valid exact functions.

Scope: reference identity only; internal mutation of referenced objects, builtins fallback and concurrent changes are not established by this control. Historical CI and current CI must be checked against their exact commits. No merge or deployment.
