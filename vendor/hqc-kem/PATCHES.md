# Local changes to hqc-kem 0.1.0-rc.0

This is the crates.io release `hqc-kem 0.1.0-rc.0` (RustCrypto, MIT OR Apache-2.0) with local changes. They are
being coordinated with the upstream maintainers; a description will be added here after coordinated disclosure.

The bundled KAT files, tests and benches were removed. Output is bit-for-bit unchanged: fourfold runs the official
HQC-256 KAT (all 100 vectors) against this copy (`tests/kat.rs`).
