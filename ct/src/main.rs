//! ctgrind check of fourfold decapsulation (SPEC §8.2, §11).
//!
//! The secret bytes of all four KEM keys (only the secret parts; public data embedded in the ML-KEM, FrodoKEM and
//! HQC secret keys is left defined) are marked *undefined* for Valgrind memcheck. Memcheck then reports every
//! conditional branch and every memory address that depends on them. The ciphertext is public. Run:
//!
//!   valgrind --error-exitcode=1 --track-origins=yes target/release/fourfold-ctgrind
//!
//! Zero reported errors means: no secret-dependent branch or table index on the executed paths (valid
//! ciphertext and FO-rejected ciphertexts for ML-KEM, FrodoKEM and HQC). It says nothing about variable-time CPU
//! instructions (e.g. division) — that is what the dudect runs are for.

use crabgrind::memcheck::{MemState, mark_memory};
use fourfold::kem::{CT_LEN, KemSecret, encapsulate};

fn mark(k: &KemSecret, state: MemState) {
    for (addr, len) in k.secret_regions() {
        mark_memory(addr as *const _, len, state).expect("run me under valgrind");
    }
}

fn main() {
    let k = KemSecret::from_master(&[7u8; 32]);
    let (ct, ss) = encapsulate(k.public(), &[9u8; 64]).expect("encapsulate");
    assert_eq!(ct.len(), CT_LEN);
    // component offsets in the ciphertext: X448 56, ML-KEM 1568, FrodoKEM 21696, HQC 14421
    let cases: [(&str, Option<usize>); 5] = [
        ("valid", None),
        ("x448 other point", Some(10)),
        ("ml-kem rejected", Some(56 + 100)),
        ("frodokem rejected", Some(56 + 1568 + 100)),
        ("hqc rejected", Some(56 + 1568 + 21696 + 100)),
    ];
    for (name, flip) in cases {
        let mut c = ct.to_vec();
        if let Some(i) = flip {
            c[i] ^= 1;
        }
        mark(&k, MemState::Undefined);
        let out = k.decapsulate(&c);
        mark(&k, MemState::Defined);
        let ok = match &out {
            Ok(s) => {
                // declassify the result (it is secret, but we only compare it here)
                mark_memory(s.as_ptr() as *const _, s.len(), MemState::Defined).ok();
                (s[..] == ss[..]) == (flip.is_none())
            }
            Err(_) => name.starts_with("x448"),
        };
        println!("{name:20} {}", if ok { "ok" } else { "UNEXPECTED RESULT" });
        assert!(ok, "{name}");
    }
    println!("valgrind errors: {}", crabgrind::valgrind::count_errors());
}
