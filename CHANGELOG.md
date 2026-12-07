# Changelog

## 0.1.0 — 2026-12-08 (preview, unaudited, format not frozen)

First public preview, released for review (draft format `FOURFLD\x02`).

- Encryption suite FF1: X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE + HQC-256 (+ optional Argon2id passphrase),
  full-transcript SHAKE256 combiner, double-AEAD `file_key` wrap and 64 KiB STREAM payload chunks (`XChaCha20-Poly1305`
  inside `AES-256-GCM-SIV` with independent keys).
- Sign-then-encrypt (`--sign` / `--verify-key`, `FLAG_SIGNED = 0x02`): single-pass streaming FS1 signature bound to
  `header_hash` (defeats surreptitious forwarding) and encrypted inside the STREAM trailer (hides signer identity and
  signature from outsiders); rejects unsigned downgrade when a signer is expected.
- Anonymous stanzas (`--anonymous`, `FLAG_ANONYMOUS = 0x01`): replaces recipient fingerprints in the header with
  random 32-byte IDs; decryptor tries every stanza without early exit.
- Signature suite FS1: Ed448 + ML-DSA-87 + SLH-DSA-SHAKE-256s, all three must verify.
- CLI: `keygen`, `import`, `list`, `encrypt`, `decrypt`, `sig-keygen`, `sign`, `verify`.
- Evidence: official KATs for every primitive, Wycheproof Ed448, ctgrind (Valgrind) on decapsulation, dudect-style
  timing tests, mutation fuzzing, `cargo deny`.
- Found while building it: non-canonical Ed448 `R` accepted by `ed448-goldilocks` (now checked by fourfold);
  non-canonical X448 small-order points accepted by `x448` (now rejected on input).
- `hqc-kem` is vendored with local changes (`vendor/hqc-kem/PATCHES.md`); details after coordinated disclosure.
- Minimal dependency tree: own argument parser and passphrase prompt; constant-time base64/hex for key files.
