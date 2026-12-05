# Known-answer vectors (tests/kat.rs)

All vectors are official, fetched 2026-12-05; each is run through the exact crate entry point that
`src/kem.rs` / `src/sig.rs` call.

| File | Source | Vectors |
|---|---|---|
| `acvp-mlkem1024_keygen.json` | NIST ACVP-Server `gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json`, ML-KEM-1024 group | 25 |
| `acvp-mlkem1024_encap.json`, `acvp-mlkem1024_decap.json` | `ML-KEM-encapDecap-FIPS203`, ML-KEM-1024 encapsulation (AFT) + decapsulation (VAL, incl. implicit rejection) | 25 + 10 |
| `acvp-mldsa87_keygen.json` | `ML-DSA-keyGen-FIPS204`, ML-DSA-87 | 25 |
| `acvp-mldsa87_sign.json` | `ML-DSA-sigGen-FIPS204`, ML-DSA-87, hedged, external, pure | 15 |
| `acvp-slhdsa_shake256s_keygen.json` | `SLH-DSA-keyGen-FIPS205`, SLH-DSA-SHAKE-256s | 10 |
| `acvp-slhdsa_shake256s_sign.json` | `SLH-DSA-sigGen-FIPS205`, SLH-DSA-SHAKE-256s, hedged, external, pure | 7 |
| `frodokem1344shake-first5.rsp` | microsoft/PQCrypto-LWEKE `FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp` (first 5 of 100; full file SHA-256 `05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd`) | 5 |
| `hqc256-first10.rsp` | gitlab.com/pqc-hqc/hqc @161cd4f `kats/ref/hqc-5/PQCkemKAT_7333.rsp` (first 10 of 100; full file SHA-256 `68d45adf1528f09554c452a5cde29929f73369b1d5374835252118c55541af5a`, identical to the copy bundled in `hqc-kem 0.1.0-rc.0`) | 10 |
| `rfc7748-x448.json` | RFC 7748 §5.2 (2 vectors, 1 and 1 000 iterations) and §6.2 (ECDH) | 5 |
| `rfc8032-ed448.json` | RFC 8032 §7.4, Ed448 without context | 8 |

FrodoKEM `.rsp` randomness comes from the NIST AES-256-CTR DRBG (`rng.c`), reimplemented in `tests/kat.rs`; HQC
uses its SHAKE256 KAT PRNG (seed ‖ 0x00). The full 100-vector files run with
`FOURFOLD_FULL_KAT_DIR=<dir> cargo test --release --test kat -- --ignored` (hashes checked first); last run
2026-12-05: FrodoKEM-1344-SHAKE 100/100, HQC-256 100/100.

- `wycheproof-ed448.json` — Project Wycheproof (C2SP), `testvectors_v1/ed448_test.json`, 87 vectors (17 valid,
  70 invalid), run through `fourfold::sig::ed448_verify`.
