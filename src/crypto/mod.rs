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
// Only clients need public roots, which a feature cannot express.
#[cfg(not(feature = "client"))]
use webpki_roots as _;
#[cfg(not(any(feature = "glomar", feature = "aws-lc-rs")))]
compile_error!("the `nts` feature needs a crypto backend: `glomar` or `aws-lc-rs`");

use std::sync::LazyLock;

use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{SignatureVerificationAlgorithm, alg_id};
#[cfg(feature = "server")]
use rustls::sign::SigningKey;
use rustls::{NamedGroup, SignatureScheme};

pub(crate) use backend::SUPPORTED;

use crate::error::Error;

type Algorithm = &'static dyn SignatureVerificationAlgorithm;
type Scheme = (SignatureScheme, &'static [Algorithm]);

/// The backend's certificate and handshake signatures, without [`is_small_curve`]'s.
static SIGNATURES: LazyLock<(Vec<Algorithm>, Vec<Scheme>)> = LazyLock::new(|| {
    let WebPkiSupportedAlgorithms { all, mapping } =
        backend::tls_provider().signature_verification_algorithms;
    let chain = all.iter().copied().filter(|alg| !is_small_curve(*alg));
    // TLS 1.3 uses only a scheme's first algorithm.
    let handshake = mapping
        .iter()
        .copied()
        .filter(|(_, algs)| algs.first().is_some_and(|alg| !is_small_curve(*alg)));
    (chain.collect(), handshake.collect())
});

/// The backend's TLS provider without elliptic curves under 384 bits, which NIST deprecates
/// and disallows after 2027 (<https://csrc.nist.gov/projects/crypto-transitions/timelines>).
///
/// X25519 and P-256 remain as halves of the ML-KEM hybrids, which NIST allows.
pub(crate) fn tls_provider() -> CryptoProvider {
    let mut provider = backend::tls_provider();
    provider
        .kx_groups
        .retain(|group| !matches!(group.name(), NamedGroup::X25519 | NamedGroup::secp256r1));
    provider.signature_verification_algorithms = WebPkiSupportedAlgorithms {
        all: &SIGNATURES.0,
        mapping: &SIGNATURES.1,
    };
    provider
}

/// Whether `key` is P-384, P-521 or RSA, which the curves [`tls_provider`] refuses are not.
#[cfg(feature = "server")]
pub(crate) fn is_strong_key(key: &dyn SigningKey) -> bool {
    let strong = [
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::ECDSA_NISTP521_SHA512,
        SignatureScheme::RSA_PSS_SHA256,
    ];
    key.choose_scheme(&strong).is_some()
}

fn is_small_curve(alg: Algorithm) -> bool {
    [alg_id::ECDSA_P256, alg_id::ED25519].contains(&alg.public_key_alg_id())
}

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

    /// The nonce either side sends. SIV takes any length; 16 bytes needs no padding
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

    #[cfg(feature = "server")]
    pub(crate) const fn nonce_len(&self) -> usize {
        self.aead.nonce_len()
    }

    pub(crate) fn random_nonce(&self) -> Result<Vec<u8>, Error> {
        let mut nonce = vec![0; self.aead.nonce_len()];
        getrandom::fill(&mut nonce).map_err(|_e| Error::RandomUnavailable)?;
        Ok(nonce)
    }

    /// The AEAD output for `plaintext`, laid out as the algorithm's standard defines.
    pub(crate) fn seal(&self, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
        // Growing for the tag could leave a copy of the plaintext, maybe keys, in freed memory.
        let mut out = Vec::with_capacity(plaintext.len().checked_add(TAG_LEN)?);
        out.extend(plaintext);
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

    use rustls::{NamedGroup, SignatureScheme};

    use super::{Key, SUPPORTED, alg_id, tls_provider};

    #[test]
    fn tls_uses_no_curve_under_384_bits() {
        let provider = tls_provider();
        let groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert!(groups.contains(&NamedGroup::X25519MLKEM768));
        assert!(groups.contains(&NamedGroup::secp384r1));
        assert!(!groups.contains(&NamedGroup::X25519));
        assert!(!groups.contains(&NamedGroup::secp256r1));

        let signatures = provider.signature_verification_algorithms;
        let schemes = signatures.supported_schemes();
        assert!(schemes.contains(&SignatureScheme::ECDSA_NISTP384_SHA384));
        assert!(schemes.contains(&SignatureScheme::RSA_PSS_SHA256));
        assert!(!schemes.contains(&SignatureScheme::ECDSA_NISTP256_SHA256));
        assert!(!schemes.contains(&SignatureScheme::ED25519));

        let keys: Vec<_> = signatures
            .all
            .iter()
            .map(|a| a.public_key_alg_id())
            .collect();
        assert!(keys.contains(&alg_id::ECDSA_P384) && keys.contains(&alg_id::RSA_ENCRYPTION));
        assert!(!keys.contains(&alg_id::ECDSA_P256) && !keys.contains(&alg_id::ED25519));
    }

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
