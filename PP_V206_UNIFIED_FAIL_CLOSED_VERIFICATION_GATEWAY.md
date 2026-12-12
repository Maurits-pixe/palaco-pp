# PP v206 — Unified Fail-Closed Verification Gateway

DRAFT / HOLD / DENY. No issuance, merge or deployment.

Snapshot construction and one-hop dependency validation use a shared gateway requiring exact True from both verifiers. Truthy non-booleans are rejected without coercion; ordinary verification exceptions return False. Process-control BaseException subclasses propagate rather than being swallowed. Six regression methods cover valid results, non-boolean verdicts, exceptions, dependency rejection and interruption.

Scope: guarded lifecycle paths only. No external attestation, atomicity or protection against arbitrary process compromise. Validate CI against the exact final commit.
