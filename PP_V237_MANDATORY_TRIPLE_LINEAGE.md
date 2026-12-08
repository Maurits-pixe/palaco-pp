# v237 — Mandatory Triple-Lineage Gate & Transactional Receipt Continuity

New reader requires all three durable signed receipts, pinned schema and full history in one read-only snapshot before registered evidence verification. New writer checks all three receipts before and after the atomic CAS/journal write and compares the exact receipt rows before commit. Fifteen synthetic regression methods cover both interfaces, rollback, concurrency and shared connection identity.

Mandatory means within these new interfaces only. Earlier writers still share the v234 connection-local capability. Local receipts are not independent execution witnesses. External fresh anchors, authenticated catalog pins, process isolation and physical storage protection remain necessary. No live database changed. GO-13 DRAFT / HOLD / DENY. No issuance, merge or deployment.
