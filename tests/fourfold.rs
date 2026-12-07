use std::io::Cursor;

use fourfold::Error;
use fourfold::format::{
    self, Argon2Params, DecryptOptions, EncryptOptions, EncryptRandomness, SIGNED_TRAILER_LEN,
    STANZA_LEN, header_len,
};
use fourfold::kem::{CT_LEN, KemSecret};
use fourfold::keys::{PublicKey, SecretKey};
use fourfold::sig::{ED_SIG, MLDSA_SIG, SIG_LEN, SigSecret};
use fourfold::stream::ENC_CHUNK;
use fourfold::xof::shake256;

const FAST: Argon2Params = Argon2Params {
    m_kib: 64,
    t: 1,
    p: 1,
};

fn key(i: u8) -> (KemSecret, PublicKey) {
    let sk = SecretKey::from_master([i; 32]);
    let k = sk.expand();
    let pk = PublicKey::from_bytes(k.public()).unwrap();
    (k, pk)
}

fn enc(rcpts: &[PublicKey], pass: Option<&[u8]>, pt: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    format::encrypt(
        rcpts,
        pass.map(|p| (p, FAST)),
        &mut Cursor::new(pt),
        &mut out,
    )
    .unwrap();
    out
}

fn dec(k: &KemSecret, pass: Option<&[u8]>, ct: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    format::decrypt(k, pass, &mut Cursor::new(ct), &mut out)?;
    Ok(out)
}

fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 + 7) as u8).collect()
}

#[test]
fn roundtrip_sizes() {
    let (k, pk) = key(1);
    for n in [
        0usize,
        1,
        1000,
        64 * 1024 - 1,
        64 * 1024,
        64 * 1024 + 1,
        3 * 64 * 1024,
        200_001,
    ] {
        let pt = data(n);
        let ct = enc(std::slice::from_ref(&pk), None, &pt);
        assert_eq!(dec(&k, None, &ct).unwrap(), pt, "size {n}");
        let chunks = if n == 0 { 1 } else { n.div_ceil(64 * 1024) };
        assert_eq!(
            ct.len(),
            header_len(format::SUITE_FF1, 1) + n + 32 * chunks,
            "size {n}"
        );
    }
}

#[test]
fn three_recipients() {
    let keys: Vec<_> = (10..13).map(key).collect();
    let pks: Vec<_> = keys.iter().map(|(_, p)| p.clone()).collect();
    let pt = data(70_000);
    let ct = enc(&pks, None, &pt);
    for (k, _) in &keys {
        assert_eq!(dec(k, None, &ct).unwrap(), pt);
    }
    let (outsider, _) = key(99);
    assert!(matches!(dec(&outsider, None, &ct), Err(Error::Decrypt)));
}

#[test]
fn passphrase_layer() {
    let (k, pk) = key(2);
    let pt = data(5000);
    let ct = enc(std::slice::from_ref(&pk), Some(b"correct horse"), &pt);
    assert!(format::needs_passphrase(&ct[..12]));
    assert_eq!(dec(&k, Some(b"correct horse"), &ct).unwrap(), pt);
    assert!(matches!(dec(&k, Some(b"wrong"), &ct), Err(Error::Decrypt)));
    assert!(matches!(dec(&k, None, &ct), Err(Error::NeedPassphrase)));
    // Passphrase alone (without the key) is not enough.
    let (other, _) = key(3);
    assert!(matches!(
        dec(&other, Some(b"correct horse"), &ct),
        Err(Error::Decrypt)
    ));
}

#[test]
fn argon2_bounds_enforced_on_decrypt() {
    let (k, pk) = key(4);
    let mut ct = enc(std::slice::from_ref(&pk), Some(b"pw"), b"x");
    // m_cost field: offset 12 + 32 + 16 = 60, set to 4 GiB + 1 KiB.
    ct[60..64].copy_from_slice(&(Argon2Params::MAX_M_KIB + 1).to_be_bytes());
    assert!(matches!(dec(&k, Some(b"pw"), &ct), Err(Error::Decrypt)));
}

fn expect_fail(k: &KemSecret, pass: Option<&[u8]>, ct: &[u8], what: &str) {
    match dec(k, pass, ct) {
        Err(Error::Decrypt) => {}
        other => panic!(
            "{what}: expected generic decryption error, got {:?}",
            other.map(|v| v.len())
        ),
    }
}

#[test]
fn tamper_every_region() {
    let (k, pk) = key(5);
    let (_, pk2) = key(6);
    let pt = data(3 * 64 * 1024 + 123);
    for pass in [None, Some(&b"pw"[..])] {
        let ct = enc(&[pk.clone(), pk2.clone()], pass, &pt);
        let suite = if pass.is_some() {
            format::SUITE_FF1P
        } else {
            format::SUITE_FF1
        };
        let hl = header_len(suite, 2);
        let st = if pass.is_some() {
            12 + 32 + 24
        } else {
            12 + 32
        };
        let mut offsets = vec![
            ("magic", 0),
            ("suite", 9),
            ("count", 10),
            ("flags", 11),
            ("file nonce", 20),
        ];
        if pass.is_some() {
            offsets.extend([
                ("salt", 50),
                ("m_cost", 63),
                ("t_cost", 64),
                ("p_cost", 65),
                ("pass reserved", 66),
            ]);
        }
        for s in 0..2 {
            let b = st + s * STANZA_LEN;
            offsets.extend([
                ("rid", b + 3),
                ("ct x448", b + 32 + 10),
                ("ct mlkem", b + 32 + 56 + 10),
                ("ct frodo", b + 32 + 56 + 1568 + 10),
                ("ct hqc", b + 32 + 56 + 1568 + 21696 + 10),
                ("wrapped key", b + 32 + CT_LEN + 5),
                ("wrapped inner tag", b + 32 + CT_LEN + 40),
                ("wrapped outer tag", b + 32 + CT_LEN + 58),
            ]);
        }
        offsets.extend([
            ("header mac", hl - 1),
            ("chunk 0", hl + 100),
            ("chunk 1 tag", hl + 2 * ENC_CHUNK - 1),
            ("last chunk", ct.len() - 1),
        ]);
        for (what, off) in offsets {
            let mut bad = ct.clone();
            bad[off] ^= 0x01;
            expect_fail(&k, pass, &bad, what);
        }
        expect_fail(&k, pass, &ct[..ct.len() - 1], "truncated by one byte");
        expect_fail(&k, pass, &ct[..hl + 3 * ENC_CHUNK], "last chunk dropped");
        expect_fail(&k, pass, &ct[..hl], "payload dropped");
        expect_fail(&k, pass, &ct[..hl - 5], "header truncated");
        let mut appended = ct.clone();
        appended.push(0);
        expect_fail(&k, pass, &appended, "appended byte");
        let mut swapped = ct.clone();
        let (a, b) = (hl, hl + ENC_CHUNK);
        let c0 = ct[a..b].to_vec();
        swapped.copy_within(b..b + ENC_CHUNK, a);
        swapped[b..b + ENC_CHUNK].copy_from_slice(&c0);
        expect_fail(&k, pass, &swapped, "swapped chunks");
        // Header of another file spliced onto this payload.
        let other = enc(&[pk.clone(), pk2.clone()], pass, &pt);
        let mut spliced = other[..hl].to_vec();
        spliced.extend_from_slice(&ct[hl..]);
        expect_fail(&k, pass, &spliced, "foreign header");
        assert_eq!(dec(&k, pass, &ct).unwrap(), pt);
    }
}

#[test]
fn wrong_key_and_garbage() {
    let (_, pk) = key(7);
    let (wrong, _) = key(8);
    let ct = enc(std::slice::from_ref(&pk), None, b"secret");
    expect_fail(&wrong, None, &ct, "wrong key");
    expect_fail(&wrong, None, b"", "empty input");
    expect_fail(
        &wrong,
        None,
        b"FOURFLD\x02\x00\x01\x01\x00",
        "header only prefix",
    );
    // Reject old draft v1 magic cleanly with generic Decrypt error.
    expect_fail(&wrong, None, b"FOURFLD\x01\x00\x01\x01\x00", "old v1 magic");
}

#[test]
fn anonymous_stanzas_hide_fingerprints_and_decrypt() {
    let keys: Vec<_> = (30..33).map(key).collect();
    let pks: Vec<_> = keys.iter().map(|(_, p)| p.clone()).collect();
    let pt = data(70_000);
    let mut ct = Vec::new();
    format::encrypt_opts(
        &pks,
        &EncryptOptions {
            passphrase: Some((b"secret-pass", FAST)),
            signer: None,
            anonymous: true,
        },
        &mut Cursor::new(&pt),
        &mut ct,
    )
    .unwrap();
    assert!(format::is_anonymous(&ct[..12]));
    assert!(!format::is_signed(&ct[..12]));
    // None of the recipient fingerprints may appear anywhere in the ciphertext header.
    let hl = header_len(format::SUITE_FF1P, pks.len());
    for pk in &pks {
        let fpr = pk.fingerprint();
        assert!(
            !ct[..hl].windows(fpr.len()).any(|w| w == fpr),
            "recipient fingerprint leaked in anonymous header"
        );
    }
    // Every intended recipient decrypts cleanly.
    for (k, _) in &keys {
        let mut out = Vec::new();
        format::decrypt_opts(
            k,
            &DecryptOptions {
                passphrase: Some(b"secret-pass"),
                signer: None,
            },
            &mut Cursor::new(&ct),
            &mut out,
        )
        .unwrap();
        assert_eq!(out, pt);
    }
    // Outsider fails with generic Error::Decrypt.
    let (outsider, _) = key(98);
    let mut out = Vec::new();
    assert!(matches!(
        format::decrypt_opts(
            &outsider,
            &DecryptOptions {
                passphrase: Some(b"secret-pass"),
                signer: None,
            },
            &mut Cursor::new(&ct),
            &mut out,
        ),
        Err(Error::Decrypt)
    ));
    // Tampering with anonymous rid is caught by header MAC.
    let mut bad_rid = ct.clone();
    bad_rid[12 + 32 + 24 + 5] ^= 0x01;
    let mut out = Vec::new();
    assert!(matches!(
        format::decrypt_opts(
            &keys[0].0,
            &DecryptOptions {
                passphrase: Some(b"secret-pass"),
                signer: None,
            },
            &mut Cursor::new(&bad_rid),
            &mut out,
        ),
        Err(Error::Decrypt)
    ));
}

#[test]
fn sign_then_encrypt_roundtrip_and_security() {
    let (k1, pk1) = key(40);
    let (k2, pk2) = key(41);
    let alice = SigSecret::from_master([51u8; 32]);
    let alice_pk = alice.public();
    let mallory_pk = SigSecret::from_master([52u8; 32]).public();

    // Test boundary sizes around chunk size (64 KiB) and trailer size (34 577 B).
    for (n, anon) in [
        (0usize, false),
        (1, false),
        (1000, true),
        (64 * 1024, false),
        (200_001, true),
    ] {
        let pt = data(n);
        let mut ct = Vec::new();
        format::encrypt_opts(
            &[pk1.clone(), pk2.clone()],
            &EncryptOptions {
                passphrase: None,
                signer: Some(&alice),
                anonymous: anon,
            },
            &mut Cursor::new(&pt),
            &mut ct,
        )
        .unwrap();
        assert!(format::is_signed(&ct[..12]));
        assert_eq!(format::is_anonymous(&ct[..12]), anon);

        // Verify expected total length includes the encrypted trailer inside STREAM.
        let inner_len = n + SIGNED_TRAILER_LEN;
        let chunks = inner_len.div_ceil(64 * 1024);
        assert_eq!(
            ct.len(),
            header_len(format::SUITE_FF1, 2) + inner_len + 32 * chunks,
            "signed size {n}"
        );

        // Both recipients verify Alice's signature.
        for k in [&k1, &k2] {
            let mut out = Vec::new();
            format::decrypt_opts(
                k,
                &DecryptOptions {
                    passphrase: None,
                    signer: Some(&alice_pk),
                },
                &mut Cursor::new(&ct),
                &mut out,
            )
            .unwrap();
            assert_eq!(out, pt, "decrypt size {n}");
        }

        // Omitting signer on a signed file fails with NeedSigner.
        let mut out = Vec::new();
        assert!(matches!(
            format::decrypt_opts(
                &k1,
                &DecryptOptions::default(),
                &mut Cursor::new(&ct),
                &mut out
            ),
            Err(Error::NeedSigner)
        ));

        // Wrong expected signer fails with BadSignature.
        let mut out = Vec::new();
        assert!(matches!(
            format::decrypt_opts(
                &k1,
                &DecryptOptions {
                    passphrase: None,
                    signer: Some(&mallory_pk),
                },
                &mut Cursor::new(&ct),
                &mut out,
            ),
            Err(Error::BadSignature)
        ));
    }

    // Unsigned file rejected when caller requires a signer (no downgrade).
    let unsigned = enc(std::slice::from_ref(&pk1), None, b"forged");
    let mut out = Vec::new();
    assert!(matches!(
        format::decrypt_opts(
            &k1,
            &DecryptOptions {
                passphrase: None,
                signer: Some(&alice_pk),
            },
            &mut Cursor::new(&unsigned),
            &mut out,
        ),
        Err(Error::BadSignature)
    ));

    // Flipping FLAG_SIGNED in header is rejected by combiner/MAC (Error::Decrypt).
    let mut ct = Vec::new();
    format::encrypt_opts(
        std::slice::from_ref(&pk1),
        &EncryptOptions {
            passphrase: None,
            signer: Some(&alice),
            anonymous: false,
        },
        &mut Cursor::new(b"hello"),
        &mut ct,
    )
    .unwrap();
    let mut stripped = ct.clone();
    stripped[11] &= !format::FLAG_SIGNED;
    let mut out = Vec::new();
    assert!(matches!(
        format::decrypt_opts(
            &k1,
            &DecryptOptions::default(),
            &mut Cursor::new(&stripped),
            &mut out
        ),
        Err(Error::Decrypt)
    ));
}

#[test]
fn signatures_and_and_semantics() {
    let sk = SigSecret::from_master([9u8; 32]);
    let pk = sk.public();
    let msg = data(100_000);
    let sig = sk.sign(&mut Cursor::new(&msg)).unwrap();
    assert_eq!(sig.len(), SIG_LEN);
    pk.verify(&mut Cursor::new(&msg), &sig).unwrap();
    let regions = [
        ("ed448", 12 + 10),
        ("ml-dsa-87", 12 + ED_SIG + 10),
        ("slh-dsa", 12 + ED_SIG + MLDSA_SIG + 10),
    ];
    for (what, off) in regions {
        let mut bad = sig.clone();
        bad[off] ^= 0x01;
        assert!(
            matches!(
                pk.verify(&mut Cursor::new(&msg), &bad),
                Err(Error::BadSignature)
            ),
            "{what}"
        );
    }
    let mut other_msg = msg.clone();
    other_msg[0] ^= 1;
    assert!(pk.verify(&mut Cursor::new(&other_msg), &sig).is_err());
    let other = SigSecret::from_master([10u8; 32]).public();
    assert!(other.verify(&mut Cursor::new(&msg), &sig).is_err());
    assert!(
        pk.verify(&mut Cursor::new(&msg), &sig[..SIG_LEN - 1])
            .is_err()
    );
    // PEM roundtrip of signing keys.
    let back = fourfold::sig::SigPublic::from_pem(&pk.to_pem()).unwrap();
    assert_eq!(back, pk);
    let sk2 = SigSecret::from_pem(&sk.to_pem()).unwrap();
    assert_eq!(sk2.public(), pk);
}

/// Deterministic test vector: fixed master seeds and randomness. Regenerate with FOURFOLD_REGEN_VECTORS=1
/// only when the format version changes.
#[test]
fn test_vector_ff1() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
    let txt = dir.join("ff1.txt");
    let bin = dir.join("ff1-1.bin");
    let sk = SecretKey::from_master(core::array::from_fn(|i| i as u8));
    let k = sk.expand();
    let pk = PublicKey::from_bytes(k.public()).unwrap();
    let rnd = EncryptRandomness {
        file_key: [0x11; 32],
        file_nonce: [0x22; 32],
        salt: [0x33; 16],
        stanza: vec![core::array::from_fn(|i| (0x80 + i) as u8)],
    };
    let pt = b"fourfold test vector v1: three families, four problems".to_vec();
    let mut ct = Vec::new();
    format::encrypt_with(
        std::slice::from_ref(&pk),
        Some((b"passphrase", FAST)),
        &rnd,
        &mut Cursor::new(&pt),
        &mut ct,
    )
    .unwrap();
    let hex = Hex;
    let body = format!(
        "# fourfold FF1P test vector 1 (deterministic; see tests/fourfold.rs)\n\
         master_seed = {}\npublic_key_shake256_32 = {}\nfingerprint = {}\nfile_key = {}\nfile_nonce = {}\n\
         argon2_salt = {}\nargon2 = m={} t={} p={}\npassphrase = passphrase\nstanza_randomness = {}\n\
         plaintext = {}\nciphertext_len = {}\nciphertext_shake256_32 = {}\nciphertext_file = ff1-1.bin\n",
        hex.encode(&core::array::from_fn::<u8, 32, _>(|i| i as u8)),
        hex.encode(&shake256::<32>(&[&pk.as_bytes()[..]])),
        hex.encode(&pk.fingerprint()),
        hex.encode(&rnd.file_key),
        hex.encode(&rnd.file_nonce),
        hex.encode(&rnd.salt),
        FAST.m_kib,
        FAST.t,
        FAST.p,
        hex.encode(&rnd.stanza[0]),
        hex.encode(&pt),
        ct.len(),
        hex.encode(&shake256::<32>(&[&ct])),
    );
    if std::env::var_os("FOURFOLD_REGEN_VECTORS").is_some() || !txt.exists() {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&txt, &body).unwrap();
        std::fs::write(&bin, &ct).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(&txt).unwrap(),
        body,
        "test vector drifted"
    );
    let stored = std::fs::read(&bin).unwrap();
    assert_eq!(stored, ct);
    assert_eq!(dec(&k, Some(b"passphrase"), &stored).unwrap(), pt);
}

struct Hex;
impl Hex {
    fn encode(&self, b: &[u8]) -> String {
        base16ct::lower::encode_string(b)
    }
}
