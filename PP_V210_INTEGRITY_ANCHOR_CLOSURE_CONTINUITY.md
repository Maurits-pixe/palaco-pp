# v210 — Integrity Anchor Closure Continuity

Capture the exact v209 anchor function, code object, closure tuple and captured object identities at module initialization. Check before verifier invocation and at existing gateway revalidation boundaries. Exceptions fail closed. Six targeted regressions cover original anchor, replacement, code copy, changed or empty cell and coordinated baseline/cell substitution. Historical instrumented tests explicitly mock the new gate as well as previous gates; new tests do not.

This is bounded in-process identity evidence, not an external trust root. The new continuity checker and its own closure and global dependencies remain mutable, and transient mutations between checks are not excluded. GO-13 DRAFT / HOLD / DENY. No issuance, merge or deployment authorized.
