//! The `glomar` backend.

use glomar::aead::{AES_128_GCM_SIV, AES_SIV_CMAC_256, Aad, LessSafeKey, Nonce, UnboundKey};
use rustls::crypto::CryptoProvider;

use super::Aead;

/// Offered in this order: the mandatory algorithm first, for the widest support.
pub(crate) const SUPPORTED: &[Aead] = &[Aead::AesSivCmac256, Aead::AesGcmSiv128];

pub(crate) fn tls_provider() -> CryptoProvider {
    glomar_rustls::default_provider()
}

pub(crate) struct Key(LessSafeKey);

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Key")
    }
}

impl Key {
    pub(crate) fn new(aead: Aead, bytes: &[u8]) -> Option<Self> {
        let algorithm = match aead {
            Aead::AesSivCmac256 => &AES_SIV_CMAC_256,
            Aead::AesGcmSiv128 => &AES_128_GCM_SIV,
        };
        UnboundKey::new(algorithm, bytes)
            .ok()
            .map(|key| Self(LessSafeKey::new(key)))
    }

    /// Encrypts `in_out` and appends the tag.
    pub(crate) fn seal(&self, nonce: &[u8], aad: &[u8], in_out: &mut Vec<u8>) -> Option<()> {
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
        self.0
            .seal_in_place_append_tag(nonce, Aad::from(aad), in_out)
            .ok()
    }

    /// Opens `in_out` (ciphertext, then tag) in place; returns the plaintext length.
    pub(crate) fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8]) -> Option<usize> {
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
        self.0
            .open_in_place(nonce, Aad::from(aad), in_out)
            .ok()
            .map(|plaintext| plaintext.len())
    }
}
