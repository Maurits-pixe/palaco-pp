# PP v197 — Exact Function Instance Proof Binding

DRAFT / HOLD / DENY. No issuance, merge or deployment.

The fifth leaf proof field binds the exact function instance, in addition to global namespace, bounded references, effective builtins and executable code. A distinct FunctionType object sharing code and namespace must not reuse the original proof. Three new regression methods cover unchanged identity, distinct instances with shared code and namespaces, and malformed or foreign instance evidence. Historical malformed evidence tests retain the current proof cardinality.

Scope: in-process identity evidence only. No cryptographic authentication of proof tuples, internal object mutation protection, atomicity or production authorization. CI must be checked against the exact final commit.
