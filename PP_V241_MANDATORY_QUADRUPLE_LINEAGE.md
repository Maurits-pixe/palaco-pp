# v241 — Mandatory Quadruple-Lineage Gate & Transactional Receipt Continuity

The new evidence reader checks the pinned v238 catalog, full anchored history and all four durable signed migration receipts in one read-only snapshot before verifying the registered external artifact. The new writer verifies all four receipts before and after the atomic CAS/journal update and compares their exact rows before commit. Fifteen synthetic regression methods cover reader and writer, rollback, concurrent writers and shared connection identity.

Mandatory means within these new interfaces only. Earlier writers still share the v238 connection-local capability. Local receipts are not independent execution witnesses. External fresh anchors, authenticated catalog pins, process isolation and physical storage protection remain necessary. No live database changed. GO-13 DRAFT / HOLD / DENY. No issuance, merge or deployment.
