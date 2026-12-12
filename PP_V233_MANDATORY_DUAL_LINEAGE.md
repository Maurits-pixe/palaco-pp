# v233 — Mandatory Dual-Migration Lineage Gate & Transactional Receipt Continuity

New reader requires both stored signed receipts, pinned schema and full history in one read-only snapshot before registered evidence verification. New writer checks both receipts before and after the atomic CAS/journal write and compares both exact receipt rows before commit. Fourteen synthetic regression methods cover both interfaces, rollback, concurrency and shared snapshot identity.

Mandatory means within these new interfaces only. Earlier writers still share the v230 connection-local capability. The local receipts are not independent execution witnesses. External fresh anchors, independently authenticated catalog pins, process isolation and physical storage protection remain necessary. No live database changed. GO-13 DRAFT / HOLD / DENY. No issuance, merge or deployment.
