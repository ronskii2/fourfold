//! Triple signatures, suite FS1: Ed448 + ML-DSA-87 + SLH-DSA-SHAKE-256s, all three must verify (SPEC §7).

use std::io::Read;

use ed448_goldilocks::{SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa87};
use shake::Shake256;
use shake::digest::{ExtendableOutput, Update, XofReader};
use slh_dsa::Shake256s;
use zeroize::Zeroizing;

use crate::Error;
use crate::keys::{pem_decode, pem_encode};
use crate::xof::{ShakeRng, os_random, shake256, shake256_secret};

pub const SUITE_FS1: u16 = 0x0001;
pub const SIG_MAGIC: &[u8; 8] = b"FOURSIG\x01";

pub const ED_PK: usize = 57;
pub const ED_SIG: usize = 114;
pub const MLDSA_PK: usize = 2592;
pub const MLDSA_SIG: usize = 4627;
pub const SLH_PK: usize = 64;
pub const SLH_SIG: usize = 29792;

pub const SIG_PK_LEN: usize = ED_PK + MLDSA_PK + SLH_PK;
pub const SIG_LEN: usize = 12 + ED_SIG + MLDSA_SIG + SLH_SIG;

pub const PEM_FS1_PUB: &str = "FOURFOLD FS1 PUBLIC KEY";
pub const PEM_FS1_SEC: &str = "FOURFOLD FS1 SECRET KEY";

/// Signing key: 32-byte master seed, component keys derived per SPEC §4 with "sigkeygen" labels.
pub struct SigSecret {
    master: Box<Zeroizing<[u8; 32]>>,
    _lock: Option<region::LockGuard>,
}

fn boxed(m: Zeroizing<[u8; 32]>) -> SigSecret {
    let master = Box::new(m);
    let _lock = crate::mem::lock(&master[..]);
    SigSecret { master, _lock }
}

impl core::fmt::Debug for SigSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SigSecret(..)")
    }
}

struct Expanded {
    ed: EdSigningKey,
    mldsa: ml_dsa::SigningKey<MlDsa87>,
    slh: slh_dsa::SigningKey<Shake256s>,
}

impl Expanded {
    fn public(&self) -> SigPublic {
        let mut pk = Box::new([0u8; SIG_PK_LEN]);
        pk[..ED_PK].copy_from_slice(self.ed.verifying_key().as_bytes());
        let mvk: EncodedVerifyingKey<MlDsa87> = self.mldsa.verifying_key().encode();
        pk[ED_PK..ED_PK + MLDSA_PK].copy_from_slice(&mvk);
        let svk: &slh_dsa::VerifyingKey<Shake256s> = self.slh.as_ref();
        pk[ED_PK + MLDSA_PK..].copy_from_slice(&svk.to_bytes());
        SigPublic(pk)
    }

    fn sign_representative(&self, m: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(SIG_LEN);
        out.extend_from_slice(SIG_MAGIC);
        out.extend_from_slice(&SUITE_FS1.to_be_bytes());
        out.extend_from_slice(&[0, 0]);

        let ed_sig = self.ed.sign_raw(m);
        out.extend_from_slice(&ed_sig.to_bytes());

        let seed = os_random::<64>();
        let mut rng = ShakeRng::new(b"fourfold/v1/sign/mldsa87", &seed[..]);
        let ml_sig = self
            .mldsa
            .expanded_key()
            .sign_randomized(m, ctx, &mut rng)
            .map_err(|_| Error::BadParams("ML-DSA signing failed"))?;
        out.extend_from_slice(&ml_sig.encode());

        let opt = shake256_secret::<32>(&[b"fourfold/v1/sign/slhdsa", &seed[..]]);
        let slh_sig = self
            .slh
            .try_sign_with_context(m, ctx, Some(&opt[..]))
            .map_err(|_| Error::BadParams("SLH-DSA signing failed"))?;
        out.extend_from_slice(&slh_sig.to_bytes());
        debug_assert_eq!(out.len(), SIG_LEN);
        Ok(out)
    }
}

fn lbl(n: &str) -> Vec<u8> {
    format!("fourfold/v1/sigkeygen/{n}").into_bytes()
}

impl SigSecret {
    pub fn generate() -> Self {
        boxed(os_random::<32>())
    }
    pub fn from_master(m: [u8; 32]) -> Self {
        boxed(Zeroizing::new(m))
    }
    pub fn to_pem(&self) -> Zeroizing<String> {
        pem_encode(PEM_FS1_SEC, &self.master[..])
    }
    pub fn from_pem(s: &str) -> Result<Self, Error> {
        let raw = pem_decode(PEM_FS1_SEC, s, 32)?;
        let mut m = Zeroizing::new([0u8; 32]);
        m.copy_from_slice(&raw);
        Ok(boxed(m))
    }

    fn expand(&self) -> Expanded {
        let m = &self.master[..];
        let ed_seed = shake256_secret::<57>(&[&lbl("ed448"), m]);
        let ed_secret = ed448_goldilocks::SecretKey::try_from(&ed_seed[..]).expect("57 bytes");
        let ed = EdSigningKey::from(&ed_secret);
        let ml_seed = shake256_secret::<32>(&[&lbl("mldsa87"), m]);
        let mldsa = ml_dsa::SigningKey::<MlDsa87>::from_seed(&(*ml_seed).into());
        let s = shake256_secret::<96>(&[&lbl("slhdsa-shake-256s"), m]);
        let slh = slh_dsa::SigningKey::<Shake256s>::slh_keygen_internal(
            &s[0..32],
            &s[32..64],
            &s[64..96],
        );
        Expanded { ed, mldsa, slh }
    }

    pub fn public(&self) -> SigPublic {
        let e = self.expand();
        let pk = e.public();
        drop(e);
        crate::mem::scrub_stack();
        pk
    }

    /// Sign the message read from `r`. ML-DSA and SLH-DSA are hedged with fresh OS randomness.
    pub fn sign<R: Read + ?Sized>(&self, r: &mut R) -> Result<Vec<u8>, Error> {
        let digest = hash_message(r)?;
        let e = self.expand();
        let pk = e.public();
        let m = representative(&pk, &digest);
        let out = e.sign_representative(&m, SIG_CTX);
        drop(e);
        crate::mem::scrub_stack();
        out
    }

    /// Sign a pre-hashed message bound to an encryption `header_hash` (sign-then-encrypt, SPEC §7).
    /// Returns `(signer_fingerprint, signature)`.
    pub(crate) fn sign_bound_digest(
        &self,
        header_hash: &[u8; 32],
        digest: &[u8; 128],
    ) -> Result<([u8; 32], Vec<u8>), Error> {
        let e = self.expand();
        let pk = e.public();
        let fpr = pk.fingerprint();
        let m = representative_bound(&pk, header_hash, digest);
        let out = e.sign_representative(&m, SIG_ENC_CTX);
        drop(e);
        crate::mem::scrub_stack();
        Ok((fpr, out?))
    }
}

/// Verification key: `pk_Ed448 || pk_ML-DSA-87 || pk_SLH-DSA`.
#[derive(Clone, PartialEq, Eq)]
pub struct SigPublic(Box<[u8; SIG_PK_LEN]>);

impl core::fmt::Debug for SigPublic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "SigPublic({})",
            base16ct::lower::encode_string(&self.fingerprint()[..8])
        )
    }
}

/// Strict Ed448 (RFC 8032, empty context) verification of the FS1 component. Rejects non-canonical encodings the
/// underlying crate accepts: bits 448..454 of R and of the public key must be zero (Wycheproof tcId 63-65).
pub fn ed448_verify(pk: &[u8], sig: &[u8], m: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (<[u8; ED_PK]>::try_from(pk), <[u8; ED_SIG]>::try_from(sig)) else {
        return false;
    };
    if pk[ED_PK - 1] & 0x7f != 0 || sig[ED_PK - 1] & 0x7f != 0 || sig[ED_SIG - 1] != 0 {
        return false;
    }
    let Ok(vk) = EdVerifyingKey::from_bytes(&pk) else {
        return false;
    };
    vk.verify_raw(&ed448_goldilocks::Signature::from_bytes(&sig), m)
        .is_ok()
}

impl SigPublic {
    pub fn to_pem(&self) -> String {
        pem_encode(PEM_FS1_PUB, &self.0[..]).to_string()
    }
    /// `SHAKE256("fourfold/v1/fpr/fs1" || pk, 32)` (distinct label from FF1 keys).
    pub fn fingerprint(&self) -> [u8; 32] {
        shake256::<32>(&[b"fourfold/v1/fpr/fs1", &self.0[..]])
    }
    pub fn from_pem(s: &str) -> Result<Self, Error> {
        let raw = pem_decode(PEM_FS1_PUB, s, SIG_PK_LEN)?;
        let mut b = Box::new([0u8; SIG_PK_LEN]);
        b.copy_from_slice(&raw);
        Ok(Self(b))
    }
    pub fn as_bytes(&self) -> &[u8; SIG_PK_LEN] {
        &self.0
    }

    /// Verify `sig` over the message read from `r`. All three component signatures are always checked
    /// (no short circuit); the result is their logical AND.
    pub fn verify<R: Read + ?Sized>(&self, r: &mut R, sig: &[u8]) -> Result<(), Error> {
        if sig.len() != SIG_LEN
            || &sig[..8] != SIG_MAGIC
            || sig[8..10] != SUITE_FS1.to_be_bytes()
            || sig[10..12] != [0, 0]
        {
            return Err(Error::BadSignature);
        }
        let digest = hash_message(r)?;
        let m = representative(self, &digest);
        self.verify_representative(&m, SIG_CTX, sig)
    }

    /// Verify a sign-then-encrypt signature bound to `header_hash` over a pre-hashed plaintext.
    pub(crate) fn verify_bound_digest(
        &self,
        header_hash: &[u8; 32],
        digest: &[u8; 128],
        sig: &[u8],
    ) -> Result<(), Error> {
        if sig.len() != SIG_LEN
            || &sig[..8] != SIG_MAGIC
            || sig[8..10] != SUITE_FS1.to_be_bytes()
            || sig[10..12] != [0, 0]
        {
            return Err(Error::BadSignature);
        }
        let m = representative_bound(self, header_hash, digest);
        self.verify_representative(&m, SIG_ENC_CTX, sig)
    }

    fn verify_representative(&self, m: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
        let (ed_s, rest) = sig[12..].split_at(ED_SIG);
        let (ml_s, slh_s) = rest.split_at(MLDSA_SIG);
        let pk = &self.0[..];

        let ed_ok = ed448_verify(&pk[..ED_PK], ed_s, m);

        let ml_ok = (|| {
            let vk_enc =
                EncodedVerifyingKey::<MlDsa87>::try_from(&pk[ED_PK..ED_PK + MLDSA_PK]).ok()?;
            let vk = ml_dsa::VerifyingKey::<MlDsa87>::decode(&vk_enc);
            let s_enc = EncodedSignature::<MlDsa87>::try_from(ml_s).ok()?;
            let s = ml_dsa::Signature::<MlDsa87>::decode(&s_enc)?;
            vk.verify_with_context(m, ctx, &s).then_some(())
        })()
        .is_some();

        let slh_ok = (|| {
            let vk = slh_dsa::VerifyingKey::<Shake256s>::try_from(&pk[ED_PK + MLDSA_PK..]).ok()?;
            let s = slh_dsa::Signature::<Shake256s>::try_from(slh_s).ok()?;
            vk.try_verify_with_context(m, ctx, &s).ok()
        })()
        .is_some();

        if ed_ok & ml_ok & slh_ok {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }
}

/// `SHAKE256(m, 64) ‖ SHA-512(m)`: two unrelated hash constructions (Keccak sponge and SHA-2 Merkle–Damgård), so a
/// single SHAKE256 collision no longer forges all three signatures (review B5).
/// Context string for detached ML-DSA and SLH-DSA signatures (FIPS 204/205 `ctx`).
const SIG_CTX: &[u8] = b"fourfold/v1/FS1";
/// Context string for sign-then-encrypt ML-DSA and SLH-DSA signatures (distinct domain).
const SIG_ENC_CTX: &[u8] = b"fourfold/v1/FS1-ENC";

/// Streaming dual hasher producing `SHAKE256(m, 64) ‖ SHA-512(m)`.
pub(crate) struct DualHasher {
    shake: Shake256,
    sha512: sha2::Sha512,
}

impl DualHasher {
    pub(crate) fn new() -> Self {
        Self {
            shake: Shake256::default(),
            sha512: <sha2::Sha512 as sha2::Digest>::new(),
        }
    }
    pub(crate) fn update(&mut self, data: &[u8]) {
        self.shake.update(data);
        sha2::Digest::update(&mut self.sha512, data);
    }
    pub(crate) fn finalize(self) -> [u8; 128] {
        let mut out = [0u8; 128];
        self.shake.finalize_xof().read(&mut out[..64]);
        out[64..].copy_from_slice(&sha2::Digest::finalize(self.sha512));
        out
    }
}

fn hash_message<R: Read + ?Sized>(r: &mut R) -> Result<[u8; 128], Error> {
    let mut h = DualHasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(h.finalize())
}

/// `M' = "fourfold/v1/sig" || suite || SHAKE256(pk_all, 64) || SHAKE256(message, 64) || SHA-512(message)`.
fn representative(pk: &SigPublic, digest: &[u8; 128]) -> Vec<u8> {
    let pk_hash = shake256::<64>(&[b"fourfold/v1/sig/pk", &pk.0[..]]);
    let mut m = Vec::with_capacity(15 + 2 + 64 + 128);
    m.extend_from_slice(b"fourfold/v1/sig");
    m.extend_from_slice(&SUITE_FS1.to_be_bytes());
    m.extend_from_slice(&pk_hash);
    m.extend_from_slice(digest);
    m
}

/// `M' = "fourfold/v1/sig-enc" || suite || SHAKE256(pk_all, 64) || header_hash || SHAKE256(message, 64) || SHA-512(message)`.
fn representative_bound(pk: &SigPublic, header_hash: &[u8; 32], digest: &[u8; 128]) -> Vec<u8> {
    let pk_hash = shake256::<64>(&[b"fourfold/v1/sig/pk", &pk.0[..]]);
    let mut m = Vec::with_capacity(19 + 2 + 64 + 32 + 128);
    m.extend_from_slice(b"fourfold/v1/sig-enc");
    m.extend_from_slice(&SUITE_FS1.to_be_bytes());
    m.extend_from_slice(&pk_hash);
    m.extend_from_slice(header_hash);
    m.extend_from_slice(digest);
    m
}
