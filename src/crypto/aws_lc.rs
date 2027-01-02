//! The `aws-lc-rs` backend. AWS-LC has no AES-SIV-CMAC, so only AES-128-GCM-SIV is offered:
//! servers that support only the mandatory `AEAD_AES_SIV_CMAC_256` cannot be used.

use std::sync::LazyLock;

use aws_lc_rs::aead::{AES_128_GCM_SIV, Aad, LessSafeKey, Nonce, UnboundKey};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{SignatureVerificationAlgorithm, alg_id};
use rustls::{NamedGroup, SignatureScheme};

use super::Aead;

pub(crate) const SUPPORTED: &[Aead] = &[Aead::AesGcmSiv128];

type Algorithm = &'static dyn SignatureVerificationAlgorithm;
type Scheme = (SignatureScheme, &'static [Algorithm]);

/// The backend's certificate and handshake signatures, without [`is_small_curve`]'s.
static SIGNATURES: LazyLock<(Vec<Algorithm>, Vec<Scheme>)> = LazyLock::new(|| {
    let WebPkiSupportedAlgorithms { all, mapping } =
        default_provider().signature_verification_algorithms;
    let chain = all.iter().copied().filter(|alg| !is_small_curve(*alg));
    // TLS 1.3 uses only a scheme's first algorithm.
    let handshake = mapping
        .iter()
        .copied()
        .filter(|(_, algs)| algs.first().is_some_and(|alg| !is_small_curve(*alg)));
    (chain.collect(), handshake.collect())
});

/// The default provider without the curves that [`super::tls_provider`] leaves out.
pub(crate) fn tls_provider() -> CryptoProvider {
    let mut provider = default_provider();
    provider
        .kx_groups
        .retain(|group| !matches!(group.name(), NamedGroup::X25519 | NamedGroup::secp256r1));
    provider.signature_verification_algorithms = WebPkiSupportedAlgorithms {
        all: &SIGNATURES.0,
        mapping: &SIGNATURES.1,
    };
    provider
}

fn is_small_curve(alg: Algorithm) -> bool {
    [alg_id::ECDSA_P256, alg_id::ED25519].contains(&alg.public_key_alg_id())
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
