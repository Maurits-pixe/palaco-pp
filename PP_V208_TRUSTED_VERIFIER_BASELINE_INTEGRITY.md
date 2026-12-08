# PP v208 — Trusted Verifier Baseline Integrity

DRAFT / HOLD / DENY. No issuance, merge or deployment.

The gateway requires both exact Python verifier functions and their code objects to match identities captured at module initialization. The baseline is checked at entry and at existing continuity checkpoints. Six new regression methods cover unchanged verifiers, pre-entry replacement of either verifier, code replacement, non-function callables and malformed baselines. Historical V203–V207 instrumentation tests explicitly mock the baseline predicate to isolate the behavior under test; V208 tests exercise the real predicate.

Scope: local mutable module state, not an independently authenticated trust root. Replacement of the baseline or its checker, arbitrary process compromise, ABA and atomicity are not addressed. Validate CI against the exact final commit.
