# PP v259 — Seventh Receipt Shape Guard

DRAFT / HOLD / DENY. No issuance, merge or deployment.

The seventh receipt reader checks SQLite storage classes and lengths before fetching payloads. The payload query independently enforces the same length and type predicates. The expected canonical statement must be bytes of length 1–65536; public keys must be 32 bytes and signatures 64 bytes. Python rechecks shape and canonical statement before signature verification. The existing v258 snapshot transaction and signature policy remain intact.

Four additional regression methods cover oversized statements, text instead of BLOB, oversized signatures and rejection before signature verification. The new test class also inherits v258 snapshot regressions.

Scope: this bounds materialized seventh receipt payloads, not SQLite engine work or earlier receipt readers. It does not install v257's candidate insert guard, modify the schema, authorize writes or establish external trust. CI must be checked against the exact final commit.
