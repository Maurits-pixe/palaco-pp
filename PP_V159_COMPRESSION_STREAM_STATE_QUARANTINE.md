# PALACO-PP v159 — Compression Stream State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Verified predecessor

The v158 GitHub Actions run 47506843088 completed SUCCESS on exact commit `cbdef903dea03bbef8770f8fd0fe05ebc25acba1` with both Python 3.11 and 3.12 synthetic recovery checks and independent verification of two unsigned receipts. Passing CI does not authorize identity, P.P.-number issuance, release or production.

## New protection

The bounded factory metadata snapshot rejects stateful standard-library compression and decompression stream instances before opaque identity fallback:

- `zlib.compressobj()` and `zlib.decompressobj()` native stream classes.
- `bz2.BZ2Compressor` and `bz2.BZ2Decompressor`.
- `lzma.LZMACompressor` and `lzma.LZMADecompressor`.

The classifier uses `type(item)` with `issubclass` against these known class families; it resolves zlib implementation classes using locally constructed empty objects, never supplied instances. Compressors and decompressors may change internal dictionary, buffer, checksum, input position and framing state without changing identity. Verification does not call `compress`, `decompress`, `flush`, `copy`, or any supplied instance hooks. Nested metadata receives the same quarantine, while exact supported primitives and containers remain unchanged.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. zlib compressor rejected before and after a streaming input update.
3. zlib decompressor rejected before and after processing locally compressed input.
4. bzip2 compressor and decompressor rejected before and after local processing.
5. LZMA compressor and decompressor rejected in nested and direct metadata.
6. Rejected zlib decompressor can subsequently process locally compressed input; the inspection does not consume its state.
7. Injected zlib compressor during the first result factory probe fails closed.

All new tests operate only on synthetic in-memory byte strings. No archive files, production content, credentials, network data, identities or P.P. numbers are touched.

## Scope, CI and release boundary

This finite runtime-family quarantine is not universal attestation of arbitrary custom codecs or an uncompromised interpreter. Other opaque identity-fallback paths require independent review. An exact-final-commit PASS must include Python 3.11 and 3.12 synthetic checks and independent receipt-pair verification; unsigned receipts are not release authorization.

Maintain **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment pending separate authorization and human review.
