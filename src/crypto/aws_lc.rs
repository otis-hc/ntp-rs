//! The `aws-lc-rs` backend. AWS-LC has no AES-SIV-CMAC, so only AES-128-GCM-SIV is offered:
//! servers that support only the mandatory `AEAD_AES_SIV_CMAC_256` cannot be used.

use aws_lc_rs::aead::{AES_128_GCM_SIV, Aad, LessSafeKey, Nonce, UnboundKey};
use rustls::crypto::CryptoProvider;

use super::Aead;

pub(crate) const SUPPORTED: &[Aead] = &[Aead::AesGcmSiv128];

pub(crate) fn tls_provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

pub(crate) struct Key(LessSafeKey);

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Key")
    }
}

impl Key {
    pub(crate) fn new(aead: Aead, bytes: &[u8]) -> Option<Self> {
        match aead {
            Aead::AesGcmSiv128 => UnboundKey::new(&AES_128_GCM_SIV, bytes)
                .ok()
                .map(|key| Self(LessSafeKey::new(key))),
        }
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
