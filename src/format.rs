//! File format, combiner and file-key wrapping (SPEC §3, §5).

use std::io::{Read, Write};

use argon2::{Algorithm as A2Alg, Argon2, Params as A2Params, Version as A2Version};
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit};
use zeroize::Zeroizing;

use crate::Error;
use crate::kem::{self, CT_LEN, KemSecret, PK_LEN, SS_LEN};
use crate::keys::{PublicKey, ff1_fingerprint};
use crate::stream::{self, PayloadKeys};
use crate::xof::{ct_eq, kmac256, os_random, shake256, shake256_secret};
use zeroize::Zeroize;

pub const MAGIC: &[u8; 8] = b"FOURFLD\x01";
pub const SUITE_FF1: u16 = 0x0001;
pub const SUITE_FF1P: u16 = 0x0002;
pub const MAX_RECIPIENTS: usize = 16;

const PREFIX_LEN: usize = 12;
const NONCE_LEN: usize = 32;
const PASS_BLOCK_LEN: usize = 16 + 4 + 1 + 1 + 2;
/// Recipient id = FF1 fingerprint, `SHAKE256("fourfold/v1/fpr" || pk, 32)`.
const RID_LEN: usize = 32;
const WRAPPED_LEN: usize = 32 + 16;
pub const STANZA_LEN: usize = RID_LEN + CT_LEN + WRAPPED_LEN;
const MAC_LEN: usize = 32;

/// Argon2id parameters for the optional passphrase layer (K5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory in KiB.
    pub m_kib: u32,
    pub t: u8,
    pub p: u8,
}

impl Default for Argon2Params {
    /// m = 1 GiB, t = 4, p = 1 (SPEC §5).
    fn default() -> Self {
        Self {
            m_kib: 1024 * 1024,
            t: 4,
            p: 1,
        }
    }
}

impl Argon2Params {
    /// Decryption refuses anything heavier (a foreign file must not make us burn 4 GiB × 16 passes; review B3).
    pub const MAX_M_KIB: u32 = 2 * 1024 * 1024;
    pub const MAX_T: u8 = 8;
    pub const MAX_P: u8 = 4;
    /// Encryption floor (64 MiB); the CLI allows less only with `FOURFOLD_INSECURE_KDF=1` (tests).
    pub const MIN_SECURE_M_KIB: u32 = 64 * 1024;

    fn check(&self) -> bool {
        self.p >= 1
            && self.p <= Self::MAX_P
            && self.t >= 1
            && self.t <= Self::MAX_T
            && self.m_kib >= 8 * self.p as u32
            && self.m_kib <= Self::MAX_M_KIB
    }
}

/// Total header length for a suite and recipient count; depends on nothing else.
pub fn header_len(suite: u16, n: usize) -> usize {
    let pass = if suite == SUITE_FF1P {
        PASS_BLOCK_LEN
    } else {
        0
    };
    PREFIX_LEN + NONCE_LEN + pass + n * STANZA_LEN + MAC_LEN
}

fn argon2id(pass: &[u8], salt: &[u8; 16], p: Argon2Params) -> Result<Zeroizing<[u8; 32]>, Error> {
    if !p.check() {
        return Err(Error::BadParams("Argon2 parameters out of bounds"));
    }
    let params = A2Params::new(p.m_kib, p.t as u32, p.p as u32, Some(32))
        .map_err(|_| Error::BadParams("Argon2 parameters rejected"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(A2Alg::Argon2id, A2Version::V0x13, params)
        .hash_password_into(pass, salt, out.as_mut())
        .map_err(|_| Error::BadParams("Argon2 failed"))?;
    Ok(out)
}

/// Full-transcript combiner (SPEC §3).
fn combine(
    suite: u16,
    ss: &[u8; SS_LEN],
    ss5: Option<&[u8; 32]>,
    ct: &[u8],
    pk: &[u8; PK_LEN],
) -> Zeroizing<[u8; 32]> {
    let suite_b = suite.to_be_bytes();
    let ss5: &[u8] = match ss5 {
        Some(s) => s,
        None => &[],
    };
    shake256_secret::<32>(&[b"fourfold/v1/combiner", &suite_b, ss, ss5, ct, pk])
}

/// Header MAC key: `SHAKE256("fourfold/v1/mac" || file_nonce || file_key, 32)`.
fn mac_key(file_nonce: &[u8], file_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    shake256_secret::<32>(&[b"fourfold/v1/mac", file_nonce, file_key])
}

/// `header_hash = SHAKE256("fourfold/v1/hdr" || header incl. MAC, 32)`.
fn header_hash(header: &[u8]) -> [u8; 32] {
    shake256::<32>(&[b"fourfold/v1/hdr", header])
}

/// Payload keys: `SHAKE256("fourfold/v1/payload" || file_nonce || file_key || header_hash, 64)`.
fn payload_keys(file_nonce: &[u8], file_key: &[u8; 32], hh: [u8; 32]) -> PayloadKeys {
    let k = shake256_secret::<64>(&[b"fourfold/v1/payload", file_nonce, file_key, &hh]);
    let mut inner = Zeroizing::new([0u8; 32]);
    let mut outer = Zeroizing::new([0u8; 32]);
    inner.copy_from_slice(&k[0..32]);
    outer.copy_from_slice(&k[32..64]);
    PayloadKeys {
        inner,
        outer,
        aad: hh,
    }
}

fn header_mac(mac_key: &[u8; 32], header: &[u8]) -> [u8; 32] {
    kmac256::<32>(mac_key, &[header], b"fourfold/v1/header")
}

/// Deterministic inputs for test vectors; production code uses fresh OS randomness.
#[doc(hidden)]
pub struct EncryptRandomness {
    pub file_key: [u8; 32],
    pub file_nonce: [u8; 32],
    pub salt: [u8; 16],
    pub stanza: Vec<[u8; 64]>,
}

/// Encrypt `r` to `recipients` (1..=16), optionally adding a passphrase layer.
pub fn encrypt<R: Read + ?Sized, W: Write + ?Sized>(
    recipients: &[PublicKey],
    passphrase: Option<(&[u8], Argon2Params)>,
    r: &mut R,
    w: &mut W,
) -> Result<(), Error> {
    let rnd = EncryptRandomness {
        file_key: *os_random::<32>(),
        file_nonce: *os_random::<32>(),
        salt: *os_random::<16>(),
        stanza: recipients.iter().map(|_| *os_random::<64>()).collect(),
    };
    let res = encrypt_with(recipients, passphrase, &rnd, r, w);
    // Best effort: wipe the local copy of the randomness (file key).
    let mut rnd = rnd;
    zeroize::Zeroize::zeroize(&mut rnd.file_key);
    for s in rnd.stanza.iter_mut() {
        zeroize::Zeroize::zeroize(s);
    }
    res
}

#[doc(hidden)]
pub fn encrypt_with<R: Read + ?Sized, W: Write + ?Sized>(
    recipients: &[PublicKey],
    passphrase: Option<(&[u8], Argon2Params)>,
    rnd: &EncryptRandomness,
    r: &mut R,
    w: &mut W,
) -> Result<(), Error> {
    let n = recipients.len();
    if n == 0 || n > MAX_RECIPIENTS {
        return Err(Error::BadParams("recipient count must be 1..=16"));
    }
    if rnd.stanza.len() != n {
        return Err(Error::BadParams("randomness per recipient"));
    }
    let suite = if passphrase.is_some() {
        SUITE_FF1P
    } else {
        SUITE_FF1
    };
    let file_key = Zeroizing::new(rnd.file_key);

    let mut hdr = Vec::with_capacity(header_len(suite, n));
    hdr.extend_from_slice(MAGIC);
    hdr.extend_from_slice(&suite.to_be_bytes());
    hdr.push(n as u8);
    hdr.push(0);
    hdr.extend_from_slice(&rnd.file_nonce);

    let ss5 = match passphrase {
        Some((pass, params)) => {
            let k = argon2id(pass, &rnd.salt, params)?;
            hdr.extend_from_slice(&rnd.salt);
            hdr.extend_from_slice(&params.m_kib.to_be_bytes());
            hdr.push(params.t);
            hdr.push(params.p);
            hdr.extend_from_slice(&[0, 0]);
            Some(k)
        }
        None => None,
    };

    for (pk, rand) in recipients.iter().zip(&rnd.stanza) {
        let (ct, mut ss) = kem::encapsulate(pk.as_bytes(), rand)?;
        let wrap_key = combine(suite, &ss, ss5.as_deref(), &ct[..], pk.as_bytes());
        ss.zeroize(); // ss_1..ss_4 are not needed past this point
        let wrapped = ChaCha20Poly1305::new_from_slice(&wrap_key[..])
            .expect("32-byte key")
            .encrypt(&[0u8; 12].into(), &file_key[..])
            .expect("ChaCha20-Poly1305 encryption cannot fail");
        hdr.extend_from_slice(&pk.fingerprint());
        hdr.extend_from_slice(&ct[..]);
        hdr.extend_from_slice(&wrapped);
    }

    let mut ss5 = ss5;
    if let Some(k) = ss5.as_mut() {
        k.zeroize(); // Argon2 output: no longer needed once every stanza is wrapped
    }
    let mk = mac_key(&rnd.file_nonce, &file_key);
    let mac = header_mac(&mk, &hdr);
    hdr.extend_from_slice(&mac);
    debug_assert_eq!(hdr.len(), header_len(suite, n));
    let keys = payload_keys(&rnd.file_nonce, &file_key, header_hash(&hdr));
    drop(file_key);
    w.write_all(&hdr)?;
    stream::encrypt(&keys, r, w)
}

/// Read only the 12-byte prefix to tell whether a passphrase is needed (suite FF1P).
pub fn needs_passphrase(prefix: &[u8]) -> bool {
    prefix.len() >= 10 && prefix[..8] == MAGIC[..] && prefix[8..10] == SUITE_FF1P.to_be_bytes()
}

/// Decrypt `r` with `identity` (and the passphrase if the file has one) into `w`.
pub fn decrypt<R: Read + ?Sized, W: Write + ?Sized>(
    identity: &KemSecret,
    passphrase: Option<&[u8]>,
    r: &mut R,
    w: &mut W,
) -> Result<(), Error> {
    let mut prefix = [0u8; PREFIX_LEN];
    r.read_exact(&mut prefix).map_err(|_| Error::Decrypt)?;
    if prefix[..8] != MAGIC[..] || prefix[11] != 0 {
        return Err(Error::Decrypt);
    }
    let suite = u16::from_be_bytes([prefix[8], prefix[9]]);
    if suite != SUITE_FF1 && suite != SUITE_FF1P {
        return Err(Error::Decrypt);
    }
    let n = prefix[10] as usize;
    if n == 0 || n > MAX_RECIPIENTS {
        return Err(Error::Decrypt);
    }
    // Every offset below is computed from (suite, n) only.
    let total = header_len(suite, n);
    let mut hdr = vec![0u8; total];
    hdr[..PREFIX_LEN].copy_from_slice(&prefix);
    r.read_exact(&mut hdr[PREFIX_LEN..])
        .map_err(|_| Error::Decrypt)?;

    let file_nonce = &hdr[PREFIX_LEN..PREFIX_LEN + NONCE_LEN];
    let mut off = PREFIX_LEN + NONCE_LEN;
    let pass_block = if suite == SUITE_FF1P {
        let b = &hdr[off..off + PASS_BLOCK_LEN];
        off += PASS_BLOCK_LEN;
        let salt: [u8; 16] = b[0..16].try_into().expect("fixed slice");
        let params = Argon2Params {
            m_kib: u32::from_be_bytes(b[16..20].try_into().expect("fixed slice")),
            t: b[20],
            p: b[21],
        };
        if b[22] != 0 || b[23] != 0 || !params.check() {
            return Err(Error::Decrypt);
        }
        Some((salt, params))
    } else {
        None
    };

    // Find our stanza first: Argon2 (expensive, parameters from an unauthenticated header) runs only for a file
    // that is actually addressed to us (review B3). The fingerprint is public, so this branch leaks nothing.
    let my_id = ff1_fingerprint(identity.public());
    let mine = (0..n).find(|&i| {
        let s = &hdr[off + i * STANZA_LEN..off + (i + 1) * STANZA_LEN];
        ct_eq(&s[..RID_LEN], &my_id)
    });
    let Some(i) = mine else {
        return Err(Error::Decrypt);
    };
    let ss5 = match pass_block {
        Some((salt, params)) => {
            let pass = passphrase.ok_or(Error::NeedPassphrase)?;
            Some(argon2id(pass, &salt, params).map_err(|_| Error::Decrypt)?)
        }
        None => None,
    };

    let mut file_key: Option<Zeroizing<[u8; 32]>> = None;
    {
        let s = &hdr[off + i * STANZA_LEN..off + (i + 1) * STANZA_LEN];
        let (_rid, rest) = s.split_at(RID_LEN);
        let (ct, wrapped) = rest.split_at(CT_LEN);
        if let Ok(mut ss) = identity.decapsulate(ct) {
            let wrap_key = combine(suite, &ss, ss5.as_deref(), ct, identity.public());
            ss.zeroize();
            if let Ok(k) = ChaCha20Poly1305::new_from_slice(&wrap_key[..])
                .expect("32-byte key")
                .decrypt(&[0u8; 12].into(), wrapped)
            {
                let k = Zeroizing::new(k);
                if k.len() == 32 {
                    let mut fk = Zeroizing::new([0u8; 32]);
                    fk.copy_from_slice(&k);
                    file_key = Some(fk);
                }
            }
        }
    }
    let mut ss5 = ss5;
    if let Some(k) = ss5.as_mut() {
        k.zeroize();
    }
    let file_key = file_key.ok_or(Error::Decrypt)?;
    let mk = mac_key(file_nonce, &file_key);
    let mac = header_mac(&mk, &hdr[..total - MAC_LEN]);
    if !ct_eq(&mac, &hdr[total - MAC_LEN..]) {
        return Err(Error::Decrypt);
    }
    let keys = payload_keys(file_nonce, &file_key, header_hash(&hdr));
    drop(file_key);
    stream::decrypt(&keys, r, w)
}
