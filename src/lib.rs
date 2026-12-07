//! fourfold — paranoid hybrid file encryption and triple signatures. See SPEC.md.
//!
//! **Unaudited draft.**

#![forbid(unsafe_code)]

pub mod format;
pub mod kem;
pub mod keys;
pub mod mem;
pub mod sig;
pub mod stream;
pub mod xof;

use core::fmt;

/// Library error. Every decryption failure — any layer, tampering, wrong key, truncation — is the single
/// [`Error::Decrypt`] variant, so the caller cannot learn which layer failed.
#[derive(Debug)]
pub enum Error {
    /// Decryption or authentication failed.
    Decrypt,
    /// A recipient public key is malformed.
    BadKey,
    /// Text encoding / checksum of a key is wrong.
    BadEncoding,
    /// Unsupported or malformed parameters (recipient count, Argon2 bounds, …) on the encrypting side.
    BadParams(&'static str),
    /// A passphrase is required to decrypt this file.
    NeedPassphrase,
    /// This file is signed; a signer public key is required to verify it.
    NeedSigner,
    /// Signature verification failed.
    BadSignature,
    /// I/O error.
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Decrypt => f.write_str("decryption failed"),
            Error::BadKey => f.write_str("malformed public key"),
            Error::BadEncoding => f.write_str("malformed key encoding or checksum mismatch"),
            Error::BadParams(m) => write!(f, "invalid parameters: {m}"),
            Error::NeedPassphrase => f.write_str("this file requires a passphrase"),
            Error::NeedSigner => {
                f.write_str("this file is signed; pass a signer public key to verify it")
            }
            Error::BadSignature => f.write_str("signature verification failed"),
            Error::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
