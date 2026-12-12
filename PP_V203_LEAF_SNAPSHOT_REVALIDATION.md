# PP v203 — Concurrent Mutation Detection

DRAFT / HOLD / DENY. No issuance, merge or deployment.

Capture each selected global or effective builtin reference once for proof construction. Revalidate the complete bounded proof before returning it; reject detected inconsistencies with ValueError. Normalize RuntimeError raised during nested container capture to ValueError. Five deterministic regression methods cover final verification, changed global and fallback references, changed nested contents and a failed final verification.

This is optimistic consistency checking, not atomic synchronization. ABA changes, changes after validation, and certain interleavings can remain undetected. The revalidation reuses the existing verifier and is not independent external evidence. CI must be checked against the exact final commit.
