//! Payload: STREAM construction with two cascaded AEADs (SPEC §6).
//!
//! Plaintext is split into 64 KiB chunks. Chunk nonce (12 bytes) = 11-byte big-endian counter || last flag
//! (0x01 on the final chunk, else 0x00). Each chunk is encrypted with XChaCha20-Poly1305 under `k_inner`
//! (24-byte nonce = 12 zero bytes || chunk nonce), then the result with AES-256-GCM-SIV under `k_outer`.
//! Keys are unique per file, so nonces never repeat under a key. Reordering, truncation and appended data are
//! detected by the counter and the last flag. The associated data of every chunk, in both layers, is
//! `header_hash = SHAKE256("fourfold/v1/hdr" || whole header incl. MAC, 32)`, so no header byte can be swapped
//! even if header-MAC handling had a bug.

use std::io::{Read, Write};

use aes_gcm_siv::Aes256GcmSiv;
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use zeroize::Zeroizing;

use crate::Error;

pub const CHUNK: usize = 64 * 1024;
pub const TAGS: usize = 32;
pub const ENC_CHUNK: usize = CHUNK + TAGS;

/// Payload keys derived from the file key (SPEC §6).
pub struct PayloadKeys {
    pub inner: Zeroizing<[u8; 32]>,
    pub outer: Zeroizing<[u8; 32]>,
    /// Associated data of every chunk: the header hash.
    pub aad: [u8; 32],
}

impl core::fmt::Debug for PayloadKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PayloadKeys(..)")
    }
}

struct Ciphers {
    inner: XChaCha20Poly1305,
    outer: Aes256GcmSiv,
    aad: [u8; 32],
}

impl Ciphers {
    fn new(k: &PayloadKeys) -> Self {
        Self {
            inner: XChaCha20Poly1305::new_from_slice(&k.inner[..]).expect("32-byte key"),
            outer: Aes256GcmSiv::new_from_slice(&k.outer[..]).expect("32-byte key"),
            aad: k.aad,
        }
    }
}

fn nonce(counter: u128, last: bool) -> Result<[u8; 12], Error> {
    if counter >= 1u128 << 88 {
        return Err(Error::BadParams("stream counter overflow"));
    }
    let mut n = [0u8; 12];
    n[..11].copy_from_slice(&counter.to_be_bytes()[5..16]);
    n[11] = last as u8;
    Ok(n)
}

fn seal(c: &Ciphers, n: &[u8; 12], pt: &[u8]) -> Vec<u8> {
    let mut n24 = [0u8; 24];
    n24[12..].copy_from_slice(n);
    let inner = Zeroizing::new(
        c.inner
            .encrypt(
                &n24.into(),
                Payload {
                    msg: pt,
                    aad: &c.aad,
                },
            )
            .expect("XChaCha20-Poly1305 encryption cannot fail"),
    );
    c.outer
        .encrypt(
            n.into(),
            Payload {
                msg: &inner[..],
                aad: &c.aad,
            },
        )
        .expect("AES-256-GCM-SIV encryption cannot fail")
}

fn open(c: &Ciphers, n: &[u8; 12], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let inner = Zeroizing::new(
        c.outer
            .decrypt(
                n.into(),
                Payload {
                    msg: ct,
                    aad: &c.aad,
                },
            )
            .map_err(|_| Error::Decrypt)?,
    );
    let mut n24 = [0u8; 24];
    n24[12..].copy_from_slice(n);
    let pt = c
        .inner
        .decrypt(
            &n24.into(),
            Payload {
                msg: &inner[..],
                aad: &c.aad,
            },
        )
        .map_err(|_| Error::Decrypt)?;
    Ok(Zeroizing::new(pt))
}

/// Read until `buf` is full or EOF; returns bytes read.
fn read_full<R: Read + ?Sized>(r: &mut R, buf: &mut [u8]) -> Result<usize, Error> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(n)
}

/// Encrypt everything from `r` into `w`.
pub fn encrypt<R: Read + ?Sized, W: Write + ?Sized>(
    keys: &PayloadKeys,
    r: &mut R,
    w: &mut W,
) -> Result<(), Error> {
    let c = Ciphers::new(keys);
    let mut cur = Zeroizing::new(vec![0u8; CHUNK]);
    let mut next = Zeroizing::new(vec![0u8; CHUNK]);
    let mut cur_len = read_full(r, &mut cur)?;
    let mut counter: u128 = 0;
    loop {
        // Look ahead one chunk to know whether `cur` is the last one.
        let next_len = if cur_len == CHUNK {
            read_full(r, &mut next)?
        } else {
            0
        };
        let last = next_len == 0;
        let ct = seal(&c, &nonce(counter, last)?, &cur[..cur_len]);
        w.write_all(&ct)?;
        if last {
            break;
        }
        core::mem::swap(&mut cur, &mut next);
        cur_len = next_len;
        counter += 1;
    }
    w.flush()?;
    Ok(())
}

/// Decrypt everything from `r` into `w`. Plaintext of a chunk is written only after that chunk authenticates;
/// on error, earlier chunks may already have been written (callers writing to files should write to a
/// temporary file and rename on success).
pub fn decrypt<R: Read + ?Sized, W: Write + ?Sized>(
    keys: &PayloadKeys,
    r: &mut R,
    w: &mut W,
) -> Result<(), Error> {
    let c = Ciphers::new(keys);
    let mut cur = vec![0u8; ENC_CHUNK];
    let mut next = vec![0u8; ENC_CHUNK];
    let mut cur_len = read_full(r, &mut cur)?;
    let mut counter: u128 = 0;
    loop {
        if cur_len < TAGS {
            return Err(Error::Decrypt);
        }
        let next_len = if cur_len == ENC_CHUNK {
            read_full(r, &mut next)?
        } else {
            0
        };
        let last = next_len == 0;
        let pt = open(
            &c,
            &nonce(counter, last).map_err(|_| Error::Decrypt)?,
            &cur[..cur_len],
        )?;
        if last && pt.is_empty() && counter > 0 {
            // An empty final chunk is only valid for an empty file.
            return Err(Error::Decrypt);
        }
        w.write_all(&pt)?;
        if last {
            break;
        }
        core::mem::swap(&mut cur, &mut next);
        cur_len = next_len;
        counter += 1;
    }
    w.flush()?;
    Ok(())
}
