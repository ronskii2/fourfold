# Contributing to fourfold

fourfold is a preview put up for review. Critique of the design is as welcome as code.

## Before you change anything

- Read [SPEC.md](SPEC.md). Any change to the format, combiner or primitives updates SPEC.md in the same pull request.
- The crate stays `#![forbid(unsafe_code)]`. No C or FFI cryptography (`cargo deny check` enforces it).
- No home-made primitives: only the vetted pure-Rust crates listed in SPEC §8.
- Every secret type is wiped on drop and never appears in `Debug`, `Display`, logs or panics.
- Decryption failures return one generic error; no branching on which layer failed.
- Code, comments, docs, commit messages and CLI output are in English.

## Checks

```sh
cargo fmt --check
cargo clippy --release --all-targets -- -D warnings
cargo test --release                                   # includes KATs
FOURFOLD_FULL_KAT_DIR=<dir> cargo test --release --test kat -- --ignored   # full upstream FrodoKEM/HQC files
cargo deny check
```

Heavy checks (ctgrind under Valgrind, fuzzing, timing) run in [CI](.github/workflows/ci.yml); see the workflow for
the exact commands if you want to run them locally.

## Security issues

Do not open a public issue for a vulnerability; see [SECURITY.md](SECURITY.md).
