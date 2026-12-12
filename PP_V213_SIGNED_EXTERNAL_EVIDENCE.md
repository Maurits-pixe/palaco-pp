# v213 — Signed Evidence Manifest & Cryptographic Signer Binding

Read-only Ed25519 verification uses the existing CI cryptography dependency. The signed message is ASCII domain PALACO-PP:EXTERNAL-EVIDENCE-MANIFEST:v1 followed by one NUL byte and exact canonical v212 manifest bytes. Exact raw 32-byte public key, 64-byte signature and independently provisioned 32-byte SHA-256 signer pin are mandatory. The v212 manifest digest, context and artifact checks remain required. Exceptions fail closed.

Eleven synthetic regression methods use ephemeral test keys only. No production key or independent trust root is provisioned. The expected signer pin and manifest digest must originate from a separately authenticated source; caller-supplied untrusted values do not establish trust. Freshness, revocation, key rotation and external process isolation are not established. Existing gateway unchanged. GO-13 DRAFT / HOLD / DENY. No issuance, merge or deployment.
