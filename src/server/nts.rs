//! NTS-protected requests and their responses (RFC 8915 §5.7).

use tokio::time::Instant;

use super::cookies::{Association, CookieKeys};
use crate::crypto::{Aead, Key};
use crate::nts::{
    AUTHENTICATOR, COOKIE, COOKIE_PLACEHOLDER, MAX_COOKIES, UID_LEN, UNIQUE_IDENTIFIER,
    authenticator_len, authenticator_parts, open_authenticator, push_authenticator,
};
use crate::packet::{HEADER_LEN, Header, extensions, leading_extensions, push_extension};

/// What a request's extension fields ask for.
pub(super) enum Protection<'a> {
    /// Plain NTP. A unique identifier is echoed all the same (RFC 8915 §5.3).
    Plain(Option<&'a [u8]>),
    /// NTS, but the cookie or the authenticator is not valid.
    Refused(&'a [u8]),
    /// Authentic, and entitled to `cookies` new cookies.
    Authentic {
        uid: &'a [u8],
        association: Association,
        cookies: usize,
    },
}

/// Checks the extension fields of `packet`. `None` if it is to be ignored.
pub(super) fn check<'a>(
    packet: &'a [u8],
    keys: &CookieKeys,
    now: Instant,
) -> Option<Protection<'a>> {
    let (fields, _) = leading_extensions(packet.get(HEADER_LEN..)?);
    let mut uid = None;
    let mut cookie = None;
    let mut authenticator = None;
    for field in &fields {
        match field.kind {
            UNIQUE_IDENTIFIER if uid.is_none() && field.value.len() >= UID_LEN => {
                uid = Some(field.value);
            }
            COOKIE if cookie.is_none() => cookie = Some(field.value),
            UNIQUE_IDENTIFIER | COOKIE => return None,
            AUTHENTICATOR => {
                authenticator = Some(field);
                break; // Ignore unauthenticated trailing fields.
            }
            _ => {}
        }
    }
    let Some(authenticator) = authenticator else {
        return cookie.is_none().then_some(Protection::Plain(uid));
    };
    let (uid, cookie) = (uid?, cookie?);

    let Some(association) = keys.open(cookie, now) else {
        return Some(Protection::Refused(uid));
    };
    if !leaves_room(authenticator.value, association.aead) {
        return None;
    }
    let plaintext = Key::new(association.aead, &association.c2s)
        .ok()
        .and_then(|c2s| open_authenticator(packet, authenticator, &c2s));
    let Some(plaintext) = plaintext else {
        return Some(Protection::Refused(uid));
    };
    // Placeholders may be encrypted, and count only at the cookie's length (§5.5).
    let encrypted = extensions(&plaintext)?;
    if encrypted
        .iter()
        .any(|field| matches!(field.kind, UNIQUE_IDENTIFIER | COOKIE | AUTHENTICATOR))
    {
        return None;
    }
    let placeholders = fields
        .iter()
        .take_while(|field| field.start < authenticator.start)
        .chain(&encrypted)
        .filter(|field| field.kind == COOKIE_PLACEHOLDER && field.value.len() == cookie.len())
        .count();
    Some(Protection::Authentic {
        uid,
        association,
        cookies: placeholders.saturating_add(1).min(MAX_COOKIES),
    })
}

/// RFC 8915 §5.6: a client whose nonce is shorter than the server's must pad its
/// authenticator, so that the response is not longer than the request.
fn leaves_room(authenticator: &[u8], aead: Aead) -> bool {
    authenticator_parts(authenticator).is_some_and(|(nonce, ciphertext, _)| {
        authenticator.len() >= authenticator_len(nonce.max(aead.nonce_len()), ciphertext)
    })
}

/// Makes `header` an NTS NAK.
pub(super) const fn refuse(header: Header) -> Header {
    Header {
        stratum: 0,
        reference_id: *b"NTSN",
        ..header
    }
}

/// Appends the unique identifier and, encrypted, new cookies, then authenticates `response`.
pub(super) fn protect(
    response: &mut Vec<u8>,
    uid: &[u8],
    association: &Association,
    cookies: usize,
    keys: &CookieKeys,
    now: Instant,
) -> Option<()> {
    push_extension(response, UNIQUE_IDENTIFIER, uid)?;
    let mut plaintext = Vec::new();
    for cookie in keys.issue(association, cookies, now).ok()? {
        push_extension(&mut plaintext, COOKIE, &cookie)?;
    }
    let s2c = Key::new(association.aead, &association.s2c).ok()?;
    push_authenticator(response, &s2c, &plaintext).ok()
}

/// Echoes the unique identifier in a response that is not authenticated.
pub(super) fn echo(response: &mut Vec<u8>, uid: &[u8]) -> Option<()> {
    push_extension(response, UNIQUE_IDENTIFIER, uid)
}
