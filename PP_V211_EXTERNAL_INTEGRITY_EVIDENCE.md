# v211 — External Integrity Evidence & Independent Trust Boundary

A separate read-only SHA-256 comparison primitive accepts exact immutable artifact bytes and an externally provisioned 32-byte expected digest. Inputs are bounded to 16 MiB, empty artifacts and invalid types are rejected, and digest comparison uses compare_digest. This does not read files, fetch network resources, discover keys, modify the existing gateway or confer authorization.

The caller must obtain the digest over an independently authenticated channel and bind it to the intended artifact, revision, purpose and freshness. A digest supplied alongside an attacker-controlled artifact is not independent evidence. No external trust root, signature verification, trusted timestamp, or external verifier has been installed by this change. Python process compromise can still defeat the primitive. Ten synthetic regressions exercise the comparison boundary. GO-13 DRAFT / HOLD / DENY; no issuance, merge or deployment.
