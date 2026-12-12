# PP v196 — Leaf Executable Code & Namespace Proof Binding

DRAFT / HOLD / DENY. No issuance, merge or deployment.

The leaf namespace proof now includes the exact Python code object as its fourth field. Verification rejects missing, non-code and substituted code objects even when co_names remain identical. Existing global and effective builtins checks remain in place. Four new regression methods cover unchanged code, equal code copies, changed code with unchanged names, and malformed or legacy evidence. Historical malformed proof tests preserve the current cardinality where applicable.

Scope: in-process identity evidence, not cryptographic code provenance, atomic execution, or internal mutation protection. Validate CI against the exact final commit.
