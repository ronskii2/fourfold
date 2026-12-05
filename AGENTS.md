# fourfold — rules for AI agents

- Read `SPEC.md` first. Any change to the format, combiner or primitives updates `SPEC.md` in the same commit.
- `#![forbid(unsafe_code)]` stays. No C/FFI dependencies (liboqs, pqcrypto-*, *-sys crates): `cargo deny check`.
- Never invent primitives. Only the vetted pure-Rust crates listed in SPEC §8; `vendor/hqc-kem` changes are recorded
  in its `PATCHES.md` and must keep all HQC KAT vectors passing.
- Secrets: every secret type is wiped on drop, never in `Debug`/`Display`/logs/panics.
- Decryption failures return one generic error; no branching on which layer failed.
- Real keys never go into the repo; tests use derived deterministic seeds.
- README keeps the "unaudited" warning until an external review.
- Using fourfold (not developing it): `skills/fourfold/SKILL.md`.
