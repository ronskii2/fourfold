//! File format, combiner, double-AEAD file-key wrapping, anonymous stanzas and sign-then-encrypt (SPEC §3, §5, §7).

use std::io::{self, Read, Write};

use aes_gcm_siv::Aes256GcmSiv;
use argon2::{Algorithm as A2Alg, Argon2, Params as A2Params, Version as A2Version};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::kem::{self, CT_LEN, KemSecret, PK_LEN, SS_LEN};
use crate::keys::{PublicKey, ff1_fingerprint};
use crate::sig::{DualHasher, SIG_LEN, SigPublic, SigSecret};
use crate::stream::{self, PayloadKeys};
use crate::xof::{ct_eq, kmac256, os_random, shake256, shake256_secret};

pub const MAGIC: &[u8; 8] = b"FOURFLD\x02";
pub const SUITE_FF1: u16 = 0x0001;
pub const SUITE_FF1P: u16 = 0x0002;
pub const MAX_RECIPIENTS: usize = 16;

/// Header flag: stanza recipient IDs are random instead of public fingerprints (anonymous recipients).
pub const FLAG_ANONYMOUS: u8 = 0x01;
/// Header flag: the encrypted STREAM carries an appended FS1 signature bound to `header_hash`.
pub const FLAG_SIGNED: u8 = 0x02;
const KNOWN_FLAGS: u8 = FLAG_ANONYMOUS | FLAG_SIGNED;

const PREFIX_LEN: usize = 12;
const NONCE_LEN: usize = 32;
const PASS_BLOCK_LEN: usize = 16 + 4 + 1 + 1 + 2;
/// Recipient id = FF1 fingerprint (or random 32 bytes when `FLAG_ANONYMOUS` is set).
const RID_LEN: usize = 32;
/// Double-AEAD wrapped file key: 32 B file_key + 16 B XChaCha20-Poly1305 tag + 16 B AES-256-GCM-SIV tag.
const WRAPPED_LEN: usize = 32 + 16 + 16;
pub const STANZA_LEN: usize = RID_LEN + CT_LEN + WRAPPED_LEN;
const MAC_LEN: usize = 32;
/// Encrypted trailer appended inside STREAM when `FLAG_SIGNED` is set: `signer_fpr (32) || FS1 sig`.
pub const SIGNED_TRAILER_LEN: usize = 32 + SIG_LEN;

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

/// Options for [`encrypt_opts`].
#[derive(Default)]
pub struct EncryptOptions<'a> {
    pub passphrase: Option<(&'a [u8], Argon2Params)>,
    /// When set, signs the plaintext bound to `header_hash` and encrypts the signature inside the STREAM.
    pub signer: Option<&'a SigSecret>,
    /// When true, replaces recipient fingerprints in header stanzas with random 32-byte IDs.
    pub anonymous: bool,
}

/// Options for [`decrypt_opts`].
#[derive(Default)]
pub struct DecryptOptions<'a> {
    pub passphrase: Option<&'a [u8]>,
    /// Expected signer public key. Required if the file has `FLAG_SIGNED`; if set on an unsigned file,
    /// decryption fails with [`Error::BadSignature`] (no silent downgrade).
    pub signer: Option<&'a SigPublic>,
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

/// Full-transcript combiner (SPEC §3): outputs `wrap_inner (32) || wrap_outer (32)`.
fn combine(
    suite: u16,
    flags: u8,
    ss: &[u8; SS_LEN],
    ss5: Option<&[u8; 32]>,
    ct: &[u8],
    pk: &[u8; PK_LEN],
) -> Zeroizing<[u8; 64]> {
    let suite_b = suite.to_be_bytes();
    let flags_b = [flags];
    let ss5: &[u8] = match ss5 {
        Some(s) => s,
        None => &[],
    };
    shake256_secret::<64>(&[b"fourfold/v1/combiner", &suite_b, &flags_b, ss, ss5, ct, pk])
}

/// Double-AEAD wrap of `file_key` with independent keys `wrap_inner || wrap_outer`, bound to `file_nonce`.
fn wrap_file_key(wrap_keys: &[u8; 64], file_nonce: &[u8], file_key: &[u8; 32]) -> Vec<u8> {
    let inner = Zeroizing::new(
        XChaCha20Poly1305::new_from_slice(&wrap_keys[0..32])
            .expect("32-byte key")
            .encrypt(
                &[0u8; 24].into(),
                Payload {
                    msg: &file_key[..],
                    aad: file_nonce,
                },
            )
            .expect("XChaCha20-Poly1305 encryption cannot fail"),
    );
    let outer = Aes256GcmSiv::new_from_slice(&wrap_keys[32..64])
        .expect("32-byte key")
        .encrypt(
            &[0u8; 12].into(),
            Payload {
                msg: &inner[..],
                aad: file_nonce,
            },
        )
        .expect("AES-256-GCM-SIV encryption cannot fail");
    debug_assert_eq!(outer.len(), WRAPPED_LEN);
    outer
}

/// Double-AEAD unwrap of `file_key`; returns `None` on any authentication failure.
fn unwrap_file_key(
    wrap_keys: &[u8; 64],
    file_nonce: &[u8],
    wrapped: &[u8],
) -> Option<Zeroizing<[u8; 32]>> {
    let inner = Zeroizing::new(
        Aes256GcmSiv::new_from_slice(&wrap_keys[32..64])
            .expect("32-byte key")
            .decrypt(
                &[0u8; 12].into(),
                Payload {
                    msg: wrapped,
                    aad: file_nonce,
                },
            )
            .ok()?,
    );
    let pt = Zeroizing::new(
        XChaCha20Poly1305::new_from_slice(&wrap_keys[0..32])
            .expect("32-byte key")
            .decrypt(
                &[0u8; 24].into(),
                Payload {
                    msg: &inner[..],
                    aad: file_nonce,
                },
            )
            .ok()?,
    );
    if pt.len() != 32 {
        return None;
    }
    let mut fk = Zeroizing::new([0u8; 32]);
    fk.copy_from_slice(&pt);
    Some(fk)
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
    encrypt_opts(
        recipients,
        &EncryptOptions {
            passphrase,
            signer: None,
            anonymous: false,
        },
        r,
        w,
    )
}

/// Encrypt `r` to `recipients` (1..=16) with full options (passphrase, sign-then-encrypt, anonymous stanzas).
pub fn encrypt_opts<R: Read + ?Sized, W: Write + ?Sized>(
    recipients: &[PublicKey],
    opts: &EncryptOptions<'_>,
    r: &mut R,
    w: &mut W,
) -> Result<(), Error> {
    let rnd = EncryptRandomness {
        file_key: *os_random::<32>(),
        file_nonce: *os_random::<32>(),
        salt: *os_random::<16>(),
        stanza: recipients.iter().map(|_| *os_random::<64>()).collect(),
    };
    let res = encrypt_with_opts(recipients, opts, &rnd, r, w);
    // Best effort: wipe the local copy of the randomness (file key).
    let mut rnd = rnd;
    rnd.file_key.zeroize();
    for s in rnd.stanza.iter_mut() {
        s.zeroize();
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
    encrypt_with_opts(
        recipients,
        &EncryptOptions {
            passphrase,
            signer: None,
            anonymous: false,
        },
        rnd,
        r,
        w,
    )
}

#[doc(hidden)]
pub fn encrypt_with_opts<R: Read + ?Sized, W: Write + ?Sized>(
    recipients: &[PublicKey],
    opts: &EncryptOptions<'_>,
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
    let suite = if opts.passphrase.is_some() {
        SUITE_FF1P
    } else {
        SUITE_FF1
    };
    let mut flags: u8 = 0;
    if opts.anonymous {
        flags |= FLAG_ANONYMOUS;
    }
    if opts.signer.is_some() {
        flags |= FLAG_SIGNED;
    }
    let file_key = Zeroizing::new(rnd.file_key);

    let mut hdr = Vec::with_capacity(header_len(suite, n));
    hdr.extend_from_slice(MAGIC);
    hdr.extend_from_slice(&suite.to_be_bytes());
    hdr.push(n as u8);
    hdr.push(flags);
    hdr.extend_from_slice(&rnd.file_nonce);

    let ss5 = match opts.passphrase {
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
        let wrap_keys = combine(suite, flags, &ss, ss5.as_deref(), &ct[..], pk.as_bytes());
        ss.zeroize(); // ss_1..ss_4 are not needed past this point
        let wrapped = wrap_file_key(&wrap_keys, &rnd.file_nonce, &file_key);
        let rid = if opts.anonymous {
            shake256::<32>(&[b"fourfold/v1/anon-rid", rand])
        } else {
            pk.fingerprint()
        };
        hdr.extend_from_slice(&rid);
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
    let hh = header_hash(&hdr);
    let keys = payload_keys(&rnd.file_nonce, &file_key, hh);
    drop(file_key);
    w.write_all(&hdr)?;
    match opts.signer {
        None => stream::encrypt(&keys, r, w),
        Some(signer) => {
            let mut sr = SigningReader::new(r, signer, hh);
            let res = stream::encrypt(&keys, &mut sr, w);
            if let Some(sign_err) = sr.err.take() {
                return Err(sign_err);
            }
            res
        }
    }
}

/// Read only the 12-byte prefix to tell whether a passphrase is needed (suite FF1P).
pub fn needs_passphrase(prefix: &[u8]) -> bool {
    prefix.len() >= 10 && prefix[..8] == MAGIC[..] && prefix[8..10] == SUITE_FF1P.to_be_bytes()
}

/// Read only the 12-byte prefix to tell whether the file carries an encrypted signature (`FLAG_SIGNED`).
pub fn is_signed(prefix: &[u8]) -> bool {
    prefix.len() >= PREFIX_LEN && prefix[..8] == MAGIC[..] && (prefix[11] & FLAG_SIGNED) != 0
}

/// Read only the 12-byte prefix to tell whether the file uses anonymous stanzas (`FLAG_ANONYMOUS`).
pub fn is_anonymous(prefix: &[u8]) -> bool {
    prefix.len() >= PREFIX_LEN && prefix[..8] == MAGIC[..] && (prefix[11] & FLAG_ANONYMOUS) != 0
}

/// Decrypt `r` with `identity` (and the passphrase if the file has one) into `w`.
pub fn decrypt<R: Read + ?Sized, W: Write + ?Sized>(
    identity: &KemSecret,
    passphrase: Option<&[u8]>,
    r: &mut R,
    w: &mut W,
) -> Result<(), Error> {
    decrypt_opts(
        identity,
        &DecryptOptions {
            passphrase,
            signer: None,
        },
        r,
        w,
    )
}

/// Decrypt `r` with `identity` and full options (passphrase, expected signer verification).
pub fn decrypt_opts<R: Read + ?Sized, W: Write + ?Sized>(
    identity: &KemSecret,
    opts: &DecryptOptions<'_>,
    r: &mut R,
    w: &mut W,
) -> Result<(), Error> {
    let mut prefix = [0u8; PREFIX_LEN];
    r.read_exact(&mut prefix).map_err(|_| Error::Decrypt)?;
    if prefix[..8] != MAGIC[..] {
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
    let flags = prefix[11];
    if flags & !KNOWN_FLAGS != 0 {
        return Err(Error::Decrypt);
    }
    let anonymous = (flags & FLAG_ANONYMOUS) != 0;
    let signed = (flags & FLAG_SIGNED) != 0;
    if opts.signer.is_some() && !signed {
        // Caller demanded a signature from a specific key; refuse unsigned files (no downgrade).
        return Err(Error::BadSignature);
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

    // In non-anonymous mode, find our stanza by public fingerprint before running Argon2 (DoS defense, review B3).
    let matched_index = if !anonymous {
        let my_id = ff1_fingerprint(identity.public());
        let mine = (0..n).find(|&i| {
            let s = &hdr[off + i * STANZA_LEN..off + (i + 1) * STANZA_LEN];
            ct_eq(&s[..RID_LEN], &my_id)
        });
        let Some(i) = mine else {
            return Err(Error::Decrypt);
        };
        Some(i)
    } else {
        None
    };

    if signed && opts.signer.is_none() {
        return Err(Error::NeedSigner);
    }

    let ss5 = match pass_block {
        Some((salt, params)) => {
            let pass = opts.passphrase.ok_or(Error::NeedPassphrase)?;
            Some(argon2id(pass, &salt, params).map_err(|_| Error::Decrypt)?)
        }
        None => None,
    };

    let mut file_key: Option<Zeroizing<[u8; 32]>> = None;
    let try_stanza = |i: usize| -> Option<Zeroizing<[u8; 32]>> {
        let s = &hdr[off + i * STANZA_LEN..off + (i + 1) * STANZA_LEN];
        let (_rid, rest) = s.split_at(RID_LEN);
        let (ct, wrapped) = rest.split_at(CT_LEN);
        let mut ss = identity.decapsulate(ct).ok()?;
        let wrap_keys = combine(suite, flags, &ss, ss5.as_deref(), ct, identity.public());
        ss.zeroize();
        unwrap_file_key(&wrap_keys, file_nonce, wrapped)
    };

    if let Some(i) = matched_index {
        file_key = try_stanza(i);
    } else {
        // Anonymous mode: try every stanza (no early exit on match, so slot index is not leaked via timing).
        for i in 0..n {
            if let Some(fk) = try_stanza(i)
                && file_key.is_none()
            {
                file_key = Some(fk);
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
    let hh = header_hash(&hdr);
    let keys = payload_keys(file_nonce, &file_key, hh);
    drop(file_key);
    if signed {
        let expected = opts.signer.expect("checked above");
        let mut vw = VerifyingWriter::new(w);
        stream::decrypt(&keys, r, &mut vw)?;
        vw.finish(expected, &hh)
    } else {
        stream::decrypt(&keys, r, w)
    }
}

/// Streams plaintext while hashing it with `DualHasher`; on EOF signs the digest bound to `header_hash`
/// and appends `signer_fpr (32) || FS1 signature` inside the encrypted STREAM.
struct SigningReader<'a, R: Read + ?Sized> {
    inner: &'a mut R,
    signer: &'a SigSecret,
    header_hash: [u8; 32],
    hasher: Option<DualHasher>,
    trailer: Zeroizing<Vec<u8>>,
    pos: usize,
    err: Option<Error>,
}

impl<'a, R: Read + ?Sized> SigningReader<'a, R> {
    fn new(inner: &'a mut R, signer: &'a SigSecret, header_hash: [u8; 32]) -> Self {
        Self {
            inner,
            signer,
            header_hash,
            hasher: Some(DualHasher::new()),
            trailer: Zeroizing::new(Vec::new()),
            pos: 0,
            err: None,
        }
    }
}

impl<R: Read + ?Sized> Read for SigningReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some(h) = self.hasher.as_mut() {
            let n = self.inner.read(buf)?;
            if n > 0 {
                h.update(&buf[..n]);
                return Ok(n);
            }
            let digest = self.hasher.take().expect("just checked").finalize();
            match self.signer.sign_bound_digest(&self.header_hash, &digest) {
                Ok((fpr, sig)) => {
                    let mut tr = Vec::with_capacity(SIGNED_TRAILER_LEN);
                    tr.extend_from_slice(&fpr);
                    tr.extend_from_slice(&sig);
                    debug_assert_eq!(tr.len(), SIGNED_TRAILER_LEN);
                    self.trailer = Zeroizing::new(tr);
                }
                Err(e) => {
                    self.err = Some(e);
                    return Err(io::Error::other("fourfold signing failed"));
                }
            }
        }
        let rem = &self.trailer[self.pos..];
        if rem.is_empty() {
            return Ok(0);
        }
        let take = rem.len().min(buf.len());
        buf[..take].copy_from_slice(&rem[..take]);
        self.pos += take;
        Ok(take)
    }
}

/// Holds back the trailing `SIGNED_TRAILER_LEN` bytes of decrypted stream, forwarding earlier bytes to `inner`
/// and hashing them. At EOF verifies `signer_fpr` and the header-bound FS1 signature.
struct VerifyingWriter<'a, W: Write + ?Sized> {
    inner: &'a mut W,
    hasher: DualHasher,
    tail: Zeroizing<Vec<u8>>,
}

impl<'a, W: Write + ?Sized> VerifyingWriter<'a, W> {
    fn new(inner: &'a mut W) -> Self {
        Self {
            inner,
            hasher: DualHasher::new(),
            tail: Zeroizing::new(Vec::with_capacity(SIGNED_TRAILER_LEN)),
        }
    }

    fn finish(self, expected: &SigPublic, hh: &[u8; 32]) -> Result<(), Error> {
        if self.tail.len() != SIGNED_TRAILER_LEN {
            return Err(Error::Decrypt);
        }
        let (fpr, sig) = self.tail.split_at(32);
        let fpr_ok = ct_eq(fpr, &expected.fingerprint());
        let digest = self.hasher.finalize();
        // Always check all three signatures regardless of fingerprint match.
        let sig_ok = expected.verify_bound_digest(hh, &digest, sig).is_ok();
        if fpr_ok & sig_ok {
            self.inner.flush()?;
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }
}

impl<W: Write + ?Sized> Write for VerifyingWriter<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.tail.len() + data.len() <= SIGNED_TRAILER_LEN {
            self.tail.extend_from_slice(data);
            return Ok(data.len());
        }
        let emit = self.tail.len() + data.len() - SIGNED_TRAILER_LEN;
        if emit <= self.tail.len() {
            self.hasher.update(&self.tail[..emit]);
            self.inner.write_all(&self.tail[..emit])?;
            self.tail.drain(..emit);
            self.tail.extend_from_slice(data);
        } else {
            let from_data = emit - self.tail.len();
            self.hasher.update(&self.tail);
            self.inner.write_all(&self.tail)?;
            self.tail.clear();
            self.hasher.update(&data[..from_data]);
            self.inner.write_all(&data[..from_data])?;
            self.tail.extend_from_slice(&data[from_data..]);
        }
        debug_assert_eq!(self.tail.len(), SIGNED_TRAILER_LEN);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        // Do not flush buffered trailer bytes; underlying writer is flushed on verified finish.
        Ok(())
    }
}
