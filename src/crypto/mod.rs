//! NTS's AEAD algorithms and TLS provider, over the backend chosen at build time.

#[cfg(feature = "aws-lc-rs")]
#[path = "aws_lc.rs"]
mod backend;
#[cfg(all(feature = "glomar", not(feature = "aws-lc-rs")))]
#[path = "glomar.rs"]
mod backend;
// `aws-lc-rs` takes precedence; `glomar` stays enabled but unused, as with `--all-features`.
#[cfg(all(feature = "glomar", feature = "aws-lc-rs"))]
use {glomar as _, glomar_rustls as _};
#[cfg(not(any(feature = "glomar", feature = "aws-lc-rs")))]
compile_error!("the `nts` feature needs a crypto backend: `glomar` or `aws-lc-rs`");

pub(crate) use backend::{SUPPORTED, tls_provider};

use crate::error::Error;

/// Tags are 16 bytes for every supported algorithm.
pub(crate) const TAG_LEN: usize = 16;

/// An AEAD algorithm from the IANA "AEAD Algorithms" registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Aead {
    /// `AEAD_AES_SIV_CMAC_256` (RFC 5297), mandatory for NTS (RFC 8915 §4.1.5).
    #[cfg(not(feature = "aws-lc-rs"))]
    AesSivCmac256,
    /// `AEAD_AES_128_GCM_SIV` (RFC 8452).
    AesGcmSiv128,
}

impl Aead {
    pub(crate) const fn id(self) -> u16 {
        match self {
            #[cfg(not(feature = "aws-lc-rs"))]
            Self::AesSivCmac256 => 15,
            Self::AesGcmSiv128 => 30,
        }
    }

    pub(crate) fn from_id(id: u16) -> Option<Self> {
        SUPPORTED.iter().copied().find(|aead| aead.id() == id)
    }

    pub(crate) const fn key_len(self) -> usize {
        match self {
            #[cfg(not(feature = "aws-lc-rs"))]
            Self::AesSivCmac256 => 32,
            Self::AesGcmSiv128 => 16,
        }
    }

    /// The nonce a client sends. SIV takes any length; 16 bytes needs no padding
    /// (RFC 8915 §5.6, `N_REQ`).
    pub(crate) const fn nonce_len(self) -> usize {
        match self {
            #[cfg(not(feature = "aws-lc-rs"))]
            Self::AesSivCmac256 => 16,
            Self::AesGcmSiv128 => 12,
        }
    }

    /// RFC 5297 §2.6 puts SIV's tag (the synthetic IV) before the ciphertext.
    const fn tag_first(self) -> bool {
        !matches!(self, Self::AesGcmSiv128)
    }
}

/// An AEAD key, ready for repeated use.
#[derive(Debug)]
pub(crate) struct Key {
    aead: Aead,
    key: backend::Key,
}

impl Key {
    pub(crate) fn new(aead: Aead, bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            aead,
            key: backend::Key::new(aead, bytes).ok_or(Error::KeProtocol)?,
        })
    }

    /// The AEAD output for `plaintext`, laid out as the algorithm's standard defines.
    pub(crate) fn seal(&self, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
        let mut out = plaintext.to_vec();
        self.key.seal(nonce, aad, &mut out)?;
        if self.aead.tag_first() {
            out.rotate_right(TAG_LEN);
        }
        Some(out)
    }

    /// The plaintext of `ciphertext`, if it is authentic.
    pub(crate) fn open(&self, nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
        if ciphertext.len() < TAG_LEN {
            return None;
        }
        let mut buf = ciphertext.to_vec();
        if self.aead.tag_first() {
            buf.rotate_left(TAG_LEN);
        }
        let len = self.key.open(nonce, aad, &mut buf)?;
        buf.truncate(len);
        Some(buf)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::{Key, SUPPORTED};

    #[test]
    fn seals_and_opens_every_algorithm() {
        for &aead in SUPPORTED {
            let bytes: Vec<u8> = (0..aead.key_len()).map(|_| rand::random()).collect();
            let key = Key::new(aead, &bytes).unwrap();
            let nonce: Vec<u8> = (0..aead.nonce_len()).map(|_| rand::random()).collect();
            let aad: [u8; 48] = rand::random();
            let plaintext: [u8; 40] = rand::random();

            let mut sealed = key.seal(&nonce, &aad, &plaintext).unwrap();
            assert_eq!(key.open(&nonce, &aad, &sealed).unwrap(), plaintext);
            let at = rand::random_range(0..sealed.len());
            sealed[at] ^= 1;
            assert_eq!(key.open(&nonce, &aad, &sealed), None);
        }
    }
}
