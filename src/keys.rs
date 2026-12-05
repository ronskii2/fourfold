//! Key types, PEM files and fingerprints (SPEC §4).
//!
//! Keys are too large for the command line (an FF1 public key is ≈30 KB), so they live in PEM-wrapped files:
//! `-----BEGIN FOURFOLD FF1 PUBLIC KEY-----` / `-----BEGIN FOURFOLD FF1 SECRET KEY-----` (standard base64,
//! 64 columns). The secret file holds only the 32-byte master seed.
//!
//! Fingerprint of an FF1 public key = `SHAKE256("fourfold/v1/fpr" || pk, 32)`; it is also the recipient id
//! stored in every header stanza.

use base64ct::{Base64, Encoding};
use zeroize::Zeroizing;

use crate::Error;
use crate::kem::{KemSecret, PK_LEN};
use crate::xof::{os_random, shake256};

pub const PEM_FF1_PUB: &str = "FOURFOLD FF1 PUBLIC KEY";
pub const PEM_FF1_SEC: &str = "FOURFOLD FF1 SECRET KEY";

/// Wrap bytes in a PEM block with the given label (constant-time base64: the block may hold a secret key).
pub fn pem_encode(label: &str, data: &[u8]) -> Zeroizing<String> {
    let mut b64 = Zeroizing::new(vec![0u8; Base64::encoded_len(data)]);
    let b64 = Base64::encode(data, &mut b64).expect("buffer has the encoded length");
    let mut s = Zeroizing::new(String::with_capacity(b64.len() + b64.len() / 64 + 80));
    s.push_str("-----BEGIN ");
    s.push_str(label);
    s.push_str("-----\n");
    for line in b64.as_bytes().chunks(64) {
        s.push_str(core::str::from_utf8(line).expect("base64 is ASCII"));
        s.push('\n');
    }
    s.push_str("-----END ");
    s.push_str(label);
    s.push_str("-----\n");
    s
}

/// Extract and decode the first PEM block with `label`; the decoded length must equal `len`.
pub fn pem_decode(label: &str, text: &str, len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin).ok_or(Error::BadEncoding)? + begin.len();
    let stop = text[start..].find(&end).ok_or(Error::BadEncoding)? + start;
    let body: Zeroizing<String> = Zeroizing::new(
        text[start..stop]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect(),
    );
    let mut raw = Zeroizing::new(vec![0u8; len + 3]);
    let n = Base64::decode(body.as_bytes(), &mut raw)
        .map_err(|_| Error::BadEncoding)?
        .len();
    if n != len {
        return Err(Error::BadEncoding);
    }
    raw.truncate(len);
    Ok(raw)
}

/// Fingerprint as lowercase hex in groups of 4 characters.
pub fn fingerprint_hex(fpr: &[u8; 32]) -> String {
    let h = base16ct::lower::encode_string(fpr);
    h.as_bytes()
        .chunks(4)
        .map(|c| core::str::from_utf8(c).expect("hex is ASCII"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// An FF1 recipient public key: `pk_X448 || pk_ML-KEM-1024 || pk_FrodoKEM-1344 || pk_HQC-256`.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(pub(crate) Box<[u8; PK_LEN]>);

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "PublicKey({})",
            base16ct::lower::encode_string(&self.fingerprint()[..8])
        )
    }
}

/// `SHAKE256("fourfold/v1/fpr" || pk, 32)`.
pub fn ff1_fingerprint(pk: &[u8; PK_LEN]) -> [u8; 32] {
    shake256::<32>(&[b"fourfold/v1/fpr", pk])
}

impl PublicKey {
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let arr: [u8; PK_LEN] = b.try_into().map_err(|_| Error::BadKey)?;
        Ok(Self(Box::new(arr)))
    }
    pub fn as_bytes(&self) -> &[u8; PK_LEN] {
        &self.0
    }
    pub fn to_pem(&self) -> String {
        pem_encode(PEM_FF1_PUB, &self.0[..]).to_string()
    }
    pub fn from_pem(s: &str) -> Result<Self, Error> {
        let raw = pem_decode(PEM_FF1_PUB, s, PK_LEN)?;
        Self::from_bytes(&raw)
    }
    pub fn fingerprint(&self) -> [u8; 32] {
        ff1_fingerprint(&self.0)
    }
}

/// An FF1 secret key: a 32-byte master seed; all component keys are derived from it.
pub struct SecretKey {
    master: Box<Zeroizing<[u8; 32]>>,
    _lock: Option<region::LockGuard>,
}

fn boxed(m: Zeroizing<[u8; 32]>) -> SecretKey {
    let master = Box::new(m);
    let _lock = crate::mem::lock(&master[..]);
    SecretKey { master, _lock }
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

impl SecretKey {
    /// Fresh key from the OS CSPRNG.
    pub fn generate() -> Self {
        boxed(os_random::<32>())
    }
    /// Deterministic key from a given master seed (tests, test vectors, recovery).
    pub fn from_master(master: [u8; 32]) -> Self {
        boxed(Zeroizing::new(master))
    }
    pub fn to_pem(&self) -> Zeroizing<String> {
        pem_encode(PEM_FF1_SEC, &self.master[..])
    }
    pub fn from_pem(s: &str) -> Result<Self, Error> {
        let raw = pem_decode(PEM_FF1_SEC, s, 32)?;
        let mut m = Zeroizing::new([0u8; 32]);
        m.copy_from_slice(&raw);
        Ok(boxed(m))
    }
    /// Expand to component keys (expensive: FrodoKEM and HQC key generation).
    pub fn expand(&self) -> KemSecret {
        KemSecret::from_master(&self.master)
    }
    pub fn public(&self) -> PublicKey {
        PublicKey(Box::new(*self.expand().public()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_roundtrip() {
        let sk = SecretKey::from_master([5u8; 32]);
        let t = sk.to_pem();
        assert!(t.starts_with("-----BEGIN FOURFOLD FF1 SECRET KEY-----\n"));
        let sk2 = SecretKey::from_pem(&t).unwrap();
        assert_eq!(sk.master[..], sk2.master[..]);
        let pk = sk.public();
        let pt = pk.to_pem();
        assert!(pt.lines().skip(1).take(3).all(|l| l.len() == 64));
        assert_eq!(PublicKey::from_pem(&pt).unwrap(), pk);
        assert!(SecretKey::from_pem(&pt).is_err());
        assert!(PublicKey::from_pem(&t).is_err());
        let fp = fingerprint_hex(&pk.fingerprint());
        assert_eq!(fp.len(), 64 + 15);
    }
}
