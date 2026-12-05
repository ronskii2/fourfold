//! Official known-answer tests for every primitive fourfold uses, through the exact crate entry points that
//! `src/kem.rs` and `src/sig.rs` call (deterministic key generation, derandomized encapsulation, hedged signing
//! with injected randomness). Sources and hashes of the full upstream files: tests/kat/README.md.

use std::convert::Infallible;

use aes::Aes256;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
struct Hex;
impl Hex {
    fn encode(&self, b: &[u8]) -> String {
        base16ct::lower::encode_string(b)
    }
    fn decode(&self, s: &[u8]) -> Result<Vec<u8>, base16ct::Error> {
        base16ct::mixed::decode_vec(s)
    }
}
const HEX: Hex = Hex;
use rand_core::{TryCryptoRng, TryRng};
use serde_json::Value;

fn hex(s: &str) -> Vec<u8> {
    HEX.decode(s.as_bytes()).expect("hex")
}
fn field(v: &Value, k: &str) -> Vec<u8> {
    hex(v[k].as_str().unwrap_or_else(|| panic!("field {k}")))
}
fn load(name: &str) -> Vec<Value> {
    let p = format!("{}/tests/kat/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(p).expect("kat file")).expect("json")
}

/// RNG that returns a fixed byte string (ML-DSA `rnd`), then panics if asked for more.
struct FixedRng(Vec<u8>);
impl TryRng for FixedRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unreachable!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unreachable!()
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), Infallible> {
        assert!(d.len() <= self.0.len(), "rng over-read");
        let rest = self.0.split_off(d.len());
        d.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}
impl TryCryptoRng for FixedRng {}

// ---------------------------------------------------------------- ML-KEM-1024 (libcrux), NIST ACVP FIPS 203

#[test]
fn mlkem1024_acvp_keygen() {
    use libcrux_ml_kem::mlkem1024;
    let v = load("acvp-mlkem1024_keygen.json");
    assert_eq!(v.len(), 25);
    for t in &v {
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&field(t, "d"));
        seed[32..].copy_from_slice(&field(t, "z"));
        let kp = mlkem1024::generate_key_pair(seed); // the call KemSecret::from_master makes
        assert_eq!(&kp.pk()[..], &field(t, "ek")[..]);
        assert_eq!(&kp.sk()[..], &field(t, "dk")[..]);
    }
}

#[test]
fn mlkem1024_acvp_encap_decap() {
    use libcrux_ml_kem::mlkem1024;
    let v = load("acvp-mlkem1024_encap.json");
    assert_eq!(v.len(), 25);
    for t in &v {
        let ek: [u8; 1568] = field(t, "ek").try_into().unwrap();
        let ek = mlkem1024::MlKem1024PublicKey::from(ek);
        assert!(mlkem1024::validate_public_key(&ek));
        let m: [u8; 32] = field(t, "m").try_into().unwrap();
        let (c, k) = mlkem1024::encapsulate(&ek, m); // the call kem::encapsulate makes
        assert_eq!(c.as_slice(), &field(t, "c")[..]);
        assert_eq!(&k[..], &field(t, "k")[..]);
    }
    // Decapsulation VAL vectors include modified ciphertexts: expected k is the implicit-rejection key.
    let v = load("acvp-mlkem1024_decap.json");
    assert_eq!(v.len(), 10);
    for t in &v {
        let dk: [u8; 3168] = field(t, "dk").try_into().unwrap();
        let dk = mlkem1024::MlKem1024PrivateKey::from(dk);
        let c: [u8; 1568] = field(t, "c").try_into().unwrap();
        let k = mlkem1024::decapsulate(&dk, &c.into());
        assert_eq!(&k[..], &field(t, "k")[..]);
    }
}

// ---------------------------------------------------------------- FrodoKEM-1344-SHAKE, upstream PQCkemKAT_43088_shake.rsp

/// NIST SP 800-90A AES-256 CTR DRBG exactly as in the NIST PQC `rng.c` used to generate the .rsp files.
struct NistDrbg {
    key: [u8; 32],
    v: [u8; 16],
}
impl NistDrbg {
    fn new(entropy: &[u8]) -> Self {
        let mut d = Self {
            key: [0; 32],
            v: [0; 16],
        };
        d.update(Some(entropy));
        d
    }
    fn inc(&mut self) {
        for j in (0..16).rev() {
            if self.v[j] == 0xff {
                self.v[j] = 0;
            } else {
                self.v[j] += 1;
                break;
            }
        }
    }
    fn block(&self) -> [u8; 16] {
        let c = Aes256::new(&self.key.into());
        let mut b = self.v.into();
        c.encrypt_block(&mut b);
        b.into()
    }
    fn update(&mut self, data: Option<&[u8]>) {
        let mut tmp = [0u8; 48];
        for i in 0..3 {
            self.inc();
            tmp[16 * i..16 * i + 16].copy_from_slice(&self.block());
        }
        if let Some(d) = data {
            for (t, x) in tmp.iter_mut().zip(d) {
                *t ^= x;
            }
        }
        self.key.copy_from_slice(&tmp[..32]);
        self.v.copy_from_slice(&tmp[32..]);
    }
    fn randombytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(16) {
            self.inc();
            chunk.copy_from_slice(&self.block()[..chunk.len()]);
        }
        self.update(None);
    }
}
impl TryRng for NistDrbg {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unreachable!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unreachable!()
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), Infallible> {
        self.randombytes(d);
        Ok(())
    }
}
impl TryCryptoRng for NistDrbg {}

fn rsp(name: &str) -> Vec<std::collections::HashMap<String, Vec<u8>>> {
    rsp_at(&format!("{}/tests/kat/{name}", env!("CARGO_MANIFEST_DIR")))
}

fn rsp_at(p: &str) -> Vec<std::collections::HashMap<String, Vec<u8>>> {
    let text = std::fs::read_to_string(p).expect("rsp");
    let mut out = Vec::new();
    let mut cur: Option<std::collections::HashMap<String, Vec<u8>>> = None;
    for line in text.lines() {
        let Some((k, val)) = line.split_once(" = ") else {
            continue;
        };
        if k == "count" {
            if let Some(c) = cur.take() {
                out.push(c);
            }
            cur = Some(Default::default());
        } else if let Some(c) = cur.as_mut() {
            c.insert(k.to_string(), hex(val));
        }
    }
    out.extend(cur);
    out
}

#[test]
fn frodokem1344shake_upstream_kat() {
    let v = rsp("frodokem1344shake-first5.rsp");
    assert_eq!(v.len(), 5);
    frodo_check(&v);
}

/// Full upstream files (100 vectors each, 17 MB + 6 MB, not vendored): set FOURFOLD_FULL_KAT_DIR to a directory
/// holding PQCkemKAT_43088_shake.rsp and PQCkemKAT_7333.rsp; SHA-256 of both is checked first (tests/kat/README.md).
#[test]
#[ignore]
fn full_upstream_kats() {
    use sha2::Digest;
    let dir = std::env::var("FOURFOLD_FULL_KAT_DIR").expect("FOURFOLD_FULL_KAT_DIR");
    for (f, want) in [
        (
            "PQCkemKAT_43088_shake.rsp",
            "05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd",
        ),
        (
            "PQCkemKAT_7333.rsp",
            "68d45adf1528f09554c452a5cde29929f73369b1d5374835252118c55541af5a",
        ),
    ] {
        let got = sha2::Sha256::digest(std::fs::read(format!("{dir}/{f}")).unwrap());
        assert_eq!(HEX.encode(&got), want, "{f}");
    }
    let v = rsp_at(&format!("{dir}/PQCkemKAT_43088_shake.rsp"));
    assert_eq!(v.len(), 100);
    frodo_check(&v);
    let v = rsp_at(&format!("{dir}/PQCkemKAT_7333.rsp"));
    assert_eq!(v.len(), 100);
    hqc_check(&v);
    println!("full upstream KATs: FrodoKEM-1344-SHAKE 100/100, HQC-256 100/100");
}

fn frodo_check(v: &[std::collections::HashMap<String, Vec<u8>>]) {
    use frodo_kem::Algorithm;
    let alg = Algorithm::FrodoKem1344Shake;
    for t in v {
        let mut drbg = NistDrbg::new(&t["seed"]);
        let (pk, sk) = alg.generate_keypair(&mut drbg); // the call KemSecret::from_master makes (with ShakeRng)
        assert_eq!(pk.value(), &t["pk"][..], "pk");
        assert_eq!(sk.value(), &t["sk"][..], "sk");
        // Reference crypto_kem_enc draws mu || salt with one randombytes call.
        let mut r = [0u8; 32 + 64];
        drbg.randombytes(&mut r);
        let (ct, ss) = pk.encapsulate(&r[..32], &r[32..]).unwrap(); // the call kem::encapsulate makes
        assert_eq!(ct.value(), &t["ct"][..], "ct");
        assert_eq!(ss.value(), &t["ss"][..], "ss");
        let (ss2, _) = alg.decapsulate(&sk, &ct).unwrap();
        assert_eq!(ss2.value(), &t["ss"][..]);
    }
}

// ---------------------------------------------------------------- HQC-256, official KAT (reference commit 161cd4f)

struct HqcKatRng(shake::Shake256Reader);
impl HqcKatRng {
    fn new(seed: &[u8]) -> Self {
        use shake::{ExtendableOutput, Update};
        let mut h = shake::Shake256::default();
        h.update(seed);
        h.update(&[0x00]);
        Self(h.finalize_xof())
    }
    fn take<const N: usize>(&mut self) -> [u8; N] {
        use shake::XofReader;
        let mut b = [0u8; N];
        self.0.read(&mut b);
        b
    }
}

#[test]
fn hqc256_official_kat() {
    let v = rsp("hqc256-first10.rsp");
    assert_eq!(v.len(), 10);
    hqc_check(&v);
}

fn hqc_check(v: &[std::collections::HashMap<String, Vec<u8>>]) {
    use hqc_kem::{Hqc256Params, HqcKem};
    for t in v {
        let mut rng = HqcKatRng::new(&t["seed"]);
        let seed: [u8; 32] = rng.take();
        let (ek, dk) = HqcKem::<Hqc256Params>::generate_key_deterministic(&seed); // as in KemSecret::from_master
        assert_eq!(ek.as_ref(), &t["pk"][..]);
        assert_eq!(dk.as_ref(), &t["sk"][..]);
        let m: [u8; 32] = rng.take();
        let salt: [u8; 16] = rng.take();
        let (ct, ss) = ek.encapsulate_deterministic(&m, &salt).unwrap(); // as in kem::encapsulate
        assert_eq!(ct.as_ref(), &t["ct"][..]);
        assert_eq!(ss.as_ref(), &t["ss"][..]);
        assert_eq!(dk.decapsulate(&ct).as_ref(), &t["ss"][..]);
    }
}

// ---------------------------------------------------------------- X448, RFC 7748

#[test]
fn x448_rfc7748() {
    let p = format!("{}/tests/kat/rfc7748-x448.json", env!("CARGO_MANIFEST_DIR"));
    let j: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let x = |k: &[u8], u: &[u8]| -> [u8; 56] {
        let s = x448::StaticSecret::from(<[u8; 56]>::try_from(k).unwrap());
        let pk = x448::PublicKey::from_bytes(u).expect("point");
        *s.diffie_hellman(&pk).as_bytes()
    };
    for t in j["rfc7748_5_2"].as_array().unwrap() {
        assert_eq!(&x(&field(t, "k"), &field(t, "u"))[..], &field(t, "out")[..]);
    }
    let (mut k, mut u) = ([0u8; 56], [0u8; 56]);
    k[0] = 5;
    u[0] = 5;
    for i in 1..=1000 {
        let r = x(&k, &u);
        u = k;
        k = r;
        if i == 1 {
            assert_eq!(&k[..], &hex(j["iter1"].as_str().unwrap())[..]);
        }
    }
    assert_eq!(&k[..], &hex(j["iter1000"].as_str().unwrap())[..]);
    let dh = &j["dh"];
    let a = x448::StaticSecret::from(<[u8; 56]>::try_from(&field(dh, "a")[..]).unwrap());
    let b = x448::StaticSecret::from(<[u8; 56]>::try_from(&field(dh, "b")[..]).unwrap());
    assert_eq!(x448::PublicKey::from(&a).as_bytes()[..], field(dh, "A")[..]);
    assert_eq!(x448::PublicKey::from(&b).as_bytes()[..], field(dh, "B")[..]);
    let bp = x448::PublicKey::from(&b);
    assert_eq!(a.diffie_hellman(&bp).as_bytes()[..], field(dh, "K")[..]);
}

// ---------------------------------------------------------------- Ed448, RFC 8032 §7.4

#[test]
fn ed448_rfc8032() {
    use ed448_goldilocks::{SecretKey, SigningKey};
    let v = load("rfc8032-ed448.json");
    assert_eq!(v.len(), 8);
    for t in &v {
        let sk = SecretKey::try_from(&field(t, "sk")[..]).unwrap();
        let sk = SigningKey::from(&sk); // as in SigSecret::expand
        assert_eq!(
            &sk.verifying_key().as_bytes()[..],
            &field(t, "pk")[..],
            "{}",
            t["name"]
        );
        assert_eq!(
            &sk.sign_raw(&field(t, "msg")).to_bytes()[..],
            &field(t, "sig")[..],
            "{}",
            t["name"]
        );
    }
}

// ---------------------------------------------------------------- Ed448, Project Wycheproof (C2SP)

#[test]
fn ed448_wycheproof() {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/kat/wycheproof-ed448.json"
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let (mut n, mut bad) = (0, Vec::new());
    for g in doc["testGroups"].as_array().unwrap() {
        let pk = HEX
            .decode(g["publicKey"]["pk"].as_str().unwrap().as_bytes())
            .unwrap();
        for t in g["tests"].as_array().unwrap() {
            let msg = HEX.decode(t["msg"].as_str().unwrap().as_bytes()).unwrap();
            let sig = HEX.decode(t["sig"].as_str().unwrap().as_bytes()).unwrap();
            let ok = fourfold::sig::ed448_verify(&pk, &sig, &msg); // the function SigPublic::verify uses
            let expect = t["result"].as_str().unwrap() == "valid";
            if ok != expect {
                bad.push(format!("tcId {} {}", t["tcId"], t["comment"]));
            }
            n += 1;
        }
    }
    assert_eq!(n, 87);
    assert!(
        bad.is_empty(),
        "Wycheproof Ed448 mismatches:\n{}",
        bad.join("\n")
    );
}

// ---------------------------------------------------------------- ML-DSA-87, NIST ACVP FIPS 204

#[test]
#[allow(deprecated)]
fn mldsa87_acvp() {
    use ml_dsa::{ExpandedSigningKey, ExpandedSigningKeyBytes, Keypair, MlDsa87, SigningKey};
    let v = load("acvp-mldsa87_keygen.json");
    assert_eq!(v.len(), 25);
    for t in &v {
        let seed: [u8; 32] = field(t, "seed").try_into().unwrap();
        let sk = SigningKey::<MlDsa87>::from_seed(&seed.into()); // as in SigSecret::expand
        assert_eq!(&sk.verifying_key().encode()[..], &field(t, "pk")[..]);
        assert_eq!(&sk.expanded_key().to_expanded()[..], &field(t, "sk")[..]);
    }
    // Hedged (randomized) external/pure signing — the mode SigSecret::sign uses.
    let v = load("acvp-mldsa87_sign.json");
    assert_eq!(v.len(), 15);
    for t in &v {
        let bytes = ExpandedSigningKeyBytes::<MlDsa87>::try_from(&field(t, "sk")[..]).unwrap();
        let sk = ExpandedSigningKey::<MlDsa87>::from_expanded(&bytes);
        let mut rng = FixedRng(field(t, "rnd"));
        let sig = sk
            .sign_randomized(&field(t, "message"), &field(t, "context"), &mut rng)
            .unwrap();
        assert_eq!(&sig.encode()[..], &field(t, "signature")[..]);
    }
}

// ---------------------------------------------------------------- SLH-DSA-SHAKE-256s, NIST ACVP FIPS 205

#[test]
fn slhdsa_shake256s_acvp() {
    use slh_dsa::{Shake256s, SigningKey};
    let v = load("acvp-slhdsa_shake256s_keygen.json");
    assert_eq!(v.len(), 10);
    for t in &v {
        let sk = SigningKey::<Shake256s>::slh_keygen_internal(
            &field(t, "skSeed"),
            &field(t, "skPrf"),
            &field(t, "pkSeed"),
        ); // as in SigSecret::expand
        assert_eq!(&sk.to_bytes()[..], &field(t, "sk")[..]);
        let vk: &slh_dsa::VerifyingKey<Shake256s> = sk.as_ref();
        assert_eq!(&vk.to_bytes()[..], &field(t, "pk")[..]);
    }
    // Hedged external/pure signing with additional randomness — the mode SigSecret::sign uses.
    let v = load("acvp-slhdsa_shake256s_sign.json");
    assert_eq!(v.len(), 7);
    for t in &v {
        let sk = SigningKey::<Shake256s>::try_from(&field(t, "sk")[..]).unwrap();
        let sig = sk
            .try_sign_with_context(
                &field(t, "message"),
                &field(t, "context"),
                Some(&field(t, "additionalRandomness")),
            )
            .unwrap();
        assert_eq!(&sig.to_bytes()[..], &field(t, "signature")[..]);
    }
}
