//! What both sides of Network Time Security for `NTPv4` (RFC 8915) share: the records of
//! the key exchange (§4), its keys (§5.1) and the authenticator extension field (§5.6).

use std::io;

use rustls::ConnectionCommon;
use tokio::io::{AsyncRead, AsyncReadExt as _};
use zeroize::Zeroizing;

use crate::crypto::{Aead, Key};
use crate::error::Error;
use crate::packet::{Extension, HEADER_LEN, push_extension};

/// Minimum identifier length in octets (RFC 8915 §5.3).
pub(crate) const UID_LEN: usize = 32;

pub(crate) const UNIQUE_IDENTIFIER: u16 = 0x0104;
pub(crate) const COOKIE: u16 = 0x0204;
pub(crate) const COOKIE_PLACEHOLDER: u16 = 0x0304;
pub(crate) const AUTHENTICATOR: u16 = 0x0404;
/// RFC 8915 §5.7: a client holds up to eight cookies.
pub(crate) const MAX_COOKIES: usize = 8;

pub(crate) const ALPN: &[u8] = b"ntske/1";
pub(crate) const NTPV4: u16 = 0;
pub(crate) const CRITICAL: u16 = 0x8000;
pub(crate) const END_OF_MESSAGE: u16 = 0;
pub(crate) const NEXT_PROTOCOL: u16 = 1;
pub(crate) const ERROR: u16 = 2;
pub(crate) const WARNING: u16 = 3;
pub(crate) const AEAD_ALGORITHM: u16 = 4;
pub(crate) const NEW_COOKIE: u16 = 5;
pub(crate) const SERVER: u16 = 6;
pub(crate) const PORT: u16 = 7;
/// Asks for RFC 8915 keys with AES-128-GCM-SIV: chrony 4.4 and later derive them with
/// SIV-CMAC's algorithm ID unless both sides send this record (IANA, chrony's
/// `nts-compliant-128gcm` specification).
pub(crate) const COMPLIANT_128GCM_EXPORT: u16 = 1024;

const EXPORTER_LABEL: &[u8] = b"EXPORTER-network-time-security";
/// The exporter context's algorithm ID for AES-128-GCM-SIV keys unless both sides sent
/// [`COMPLIANT_128GCM_EXPORT`]: `AEAD_AES_SIV_CMAC_256`'s.
const NONCOMPLIANT_128GCM_EXPORTER_ID: u16 = 15;

/// Appends a key exchange record.
pub(crate) fn push_record(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    out.extend(kind.to_be_bytes());
    out.extend(u16::try_from(body.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend(body);
}

/// Reads one key exchange record into `body` and returns its type, critical bit included.
/// Its length counts against `remaining`; beyond that, the error is `FileTooLarge`.
pub(crate) async fn read_record(
    reader: &mut (impl AsyncRead + Unpin),
    body: &mut Vec<u8>,
    remaining: &mut usize,
) -> io::Result<u16> {
    let too_long = || io::Error::from(io::ErrorKind::FileTooLarge);
    *remaining = remaining.checked_sub(4).ok_or_else(too_long)?;
    let kind = reader.read_u16().await?;
    let len = usize::from(reader.read_u16().await?);
    *remaining = remaining.checked_sub(len).ok_or_else(too_long)?;
    body.resize(len, 0);
    reader.read_exact(body).await?;
    Ok(kind)
}

/// The client-to-server and server-to-client keys of a finished handshake (RFC 8915 §5.1).
pub(crate) fn export_keys<Side>(
    connection: &ConnectionCommon<Side>,
    aead: Aead,
    compliant_128gcm: bool,
) -> Result<[Zeroizing<Vec<u8>>; 2], rustls::Error> {
    let id = if aead == Aead::AesGcmSiv128 && !compliant_128gcm {
        NONCOMPLIANT_128GCM_EXPORTER_ID
    } else {
        aead.id()
    };
    let [id_hi, id_lo] = id.to_be_bytes();
    let export = |direction| {
        connection.export_keying_material(
            Zeroizing::new(vec![0; aead.key_len()]),
            EXPORTER_LABEL,
            Some(&[0, 0, id_hi, id_lo, direction]),
        )
    };
    Ok([export(0)?, export(1)?])
}

/// Appends the authenticator: all of `packet` so far is authenticated, and `plaintext`
/// (extension fields) is encrypted.
pub(crate) fn push_authenticator(
    packet: &mut Vec<u8>,
    key: &Key,
    plaintext: &[u8],
) -> Result<(), Error> {
    let nonce = key.random_nonce()?;
    let fail = || Error::KeProtocol;
    let ciphertext = key.seal(&nonce, packet, plaintext).ok_or_else(fail)?;
    let mut body = Vec::with_capacity(authenticator_len(nonce.len(), ciphertext.len()));
    for part in [&nonce, &ciphertext] {
        let len = u16::try_from(part.len()).map_err(|_e| fail())?;
        body.extend(len.to_be_bytes());
    }
    body.extend(&nonce);
    body.resize(body.len().next_multiple_of(4), 0);
    body.extend(&ciphertext);
    push_extension(packet, AUTHENTICATOR, &body).ok_or_else(fail)
}

/// The length of an authenticator's value: two lengths, then both parts padded to words.
pub(crate) const fn authenticator_len(nonce: usize, ciphertext: usize) -> usize {
    nonce
        .next_multiple_of(4)
        .saturating_add(ciphertext.next_multiple_of(4))
        .saturating_add(4)
}

/// The nonce and ciphertext lengths an authenticator declares, and what follows them.
pub(crate) fn authenticator_parts(value: &[u8]) -> Option<(usize, usize, &[u8])> {
    let (&[n0, n1, c0, c1], body) = value.split_first_chunk::<4>()?;
    let nonce_len = usize::from(u16::from_be_bytes([n0, n1]));
    let ciphertext_len = usize::from(u16::from_be_bytes([c0, c1]));
    Some((nonce_len, ciphertext_len, body))
}

/// Decrypts `packet`'s authenticator `field`, whose associated data is everything before
/// it. `None` if the packet is not authentic.
pub(crate) fn open_authenticator(
    packet: &[u8],
    field: &Extension<'_>,
    key: &Key,
) -> Option<Vec<u8>> {
    let aad = packet.get(..HEADER_LEN.checked_add(field.start)?)?;
    let (nonce_len, ciphertext_len, body) = authenticator_parts(field.value)?;
    let nonce = body.get(..nonce_len)?;
    let start = nonce_len.next_multiple_of(4);
    let ciphertext = body.get(start..start.checked_add(ciphertext_len)?)?;
    key.open(nonce, aad, ciphertext)
}
