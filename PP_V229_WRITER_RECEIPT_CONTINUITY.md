# v229 — Mandatory Writer Receipt Continuity & Transactional Execution Evidence Binding

The new writer verifies pinned schema, complete history and the signed durable migration receipt before CAS and journal insertion, then repeats the checks before commit within the same BEGIN IMMEDIATE transaction. Exact receipt rows must remain unchanged. The migration checkpoint must already belong to the previous history. Thirteen synthetic tests cover valid advancement, invalid anchors, missing receipts, strict verdicts, shared connection, rollback and concurrency.

Mandatory means within the new writer only. Existing v225 writers still possess the same compatibility fence capability and are not revoked by this increment. External fresh anchors, independent execution witness, trusted process/filesystem and physical storage protection remain necessary. No actual power-loss or forced process termination tests. No live database changed. GO-13 DRAFT / HOLD / DENY. No issuance, merge or deployment.
