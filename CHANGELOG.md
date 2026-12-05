# Changelog

## 0.1.0 — 2026-12-05 (preview, unaudited, format not frozen)

First public preview, released for review.

- Encryption suite FF1: X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE + HQC-256 (+ optional Argon2id passphrase),
  full-transcript SHAKE256 combiner, XChaCha20-Poly1305 inside AES-256-GCM-SIV, 64 KiB STREAM chunks.
- Signature suite FS1: Ed448 + ML-DSA-87 + SLH-DSA-SHAKE-256s, all three must verify.
- CLI: `keygen`, `import`, `list`, `encrypt`, `decrypt`, `sig-keygen`, `sign`, `verify`.
- Evidence: official KATs for every primitive, Wycheproof Ed448, ctgrind (Valgrind) on decapsulation, dudect-style
  timing tests, mutation fuzzing, `cargo deny`.
- Found while building it: non-canonical Ed448 `R` accepted by `ed448-goldilocks` (now checked by fourfold);
  non-canonical X448 small-order points accepted by `x448` (now rejected on input).
- `hqc-kem` is vendored with local changes (`vendor/hqc-kem/PATCHES.md`); details after coordinated disclosure.
- Minimal dependency tree: own argument parser and passphrase prompt; constant-time base64/hex for key files.
