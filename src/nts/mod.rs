//! Network Time Security for `NTPv4` (RFC 8915).
//!
//! Key establishment runs once per server; its cookies then secure NTP exchanges
//! without further TLS. Each cookie is sent once, and each response brings new ones,
//! so exchanges cannot be linked to each other (RFC 8915 §9.1).

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use tokio::time::{Instant, timeout};

use crate::crypto::{Aead, Key, TAG_LEN};
use crate::error::Error;
use crate::packet::{HEADER_LEN, Header, extensions, push_extension};
use crate::random;
use crate::servers::Server;

mod ke;

const UNIQUE_IDENTIFIER: u16 = 0x0104;
const COOKIE: u16 = 0x0204;
const COOKIE_PLACEHOLDER: u16 = 0x0304;
const AUTHENTICATOR: u16 = 0x0404;
/// RFC 8915 §5.7: placeholders bring the client's cookies back to eight.
const MAX_COOKIES: usize = 8;
/// RFC 8915 §5.7: reserve the IPv6 and UDP headers within the minimum MTU.
const MAX_REQUEST: usize = 1280 - 40 - 8;
const UID_LEN: usize = 32;
/// The longest cookie that still fits a request of [`MAX_REQUEST`] octets beside the
/// header, the unique identifier and an authenticator with a 16-octet nonce; each field
/// has a 4-octet header, the authenticator 4 more of lengths.
pub(crate) const MAX_COOKIE_LEN: usize =
    MAX_REQUEST - HEADER_LEN - (4 + UID_LEN) - 4 - (8 + 16 + TAG_LEN);

/// A request packet and its unique identifier.
type Request = (Vec<u8>, [u8; UID_LEN]);

/// NTS settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtsConfig {
    /// Trust anchors for NTS-KE certificates, DER-encoded. `None` trusts Mozilla's root
    /// program (`webpki-roots`).
    pub roots: Option<Vec<Vec<u8>>>,
    /// Checks certificate validity at this time instead of the system clock's.
    ///
    /// A clock far off makes valid certificates look expired or not yet valid, which is
    /// when a time sync is needed most (RFC 8915 §8.5). Set this from an independent
    /// source, such as a Roughtime measurement, to bootstrap.
    pub verify_time: Option<SystemTime>,
    /// The time allowed for a whole key exchange.
    pub timeout: Duration,
}

impl Default for NtsConfig {
    fn default() -> Self {
        Self {
            roots: None,
            verify_time: None,
            timeout: Duration::from_secs(5),
        }
    }
}

/// Keys and cookies for one NTP server.
pub(crate) struct Session {
    pub(crate) addr: SocketAddr,
    aead: Aead,
    c2s: Key,
    s2c: Key,
    cookies: VecDeque<Vec<u8>>,
    /// Whether any response was authentic.
    answered: bool,
}

/// Cookies link the exchanges they are used in (RFC 8915 §9.1): kept out of logs.
impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("addr", &self.addr)
            .field("aead", &self.aead)
            .field("cookies", &self.cookies.len())
            .finish_non_exhaustive()
    }
}

/// The outcome of checking a datagram against an outstanding request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Authentic; its header is safe to use and its cookies were stored.
    Valid(Header),
    /// An `NTSN` Kiss-o'-Death echoing the request's unique identifier.
    Nak,
    /// Not an authentic answer to the request: discard it.
    Invalid,
}

impl Session {
    pub(crate) fn new(
        addr: SocketAddr,
        aead: Aead,
        c2s: Key,
        s2c: Key,
        cookies: Vec<Vec<u8>>,
    ) -> Self {
        let mut session = Self {
            addr: crate::servers::canonical(addr),
            aead,
            c2s,
            s2c,
            cookies: VecDeque::new(),
            answered: false,
        };
        session.store(cookies);
        session
    }

    /// An NTS-protected request with `header`, and its unique identifier; `None` once the
    /// cookies run out.
    pub(crate) fn request(&mut self, header: &Header) -> Result<Option<Request>, Error> {
        let Some(mut cookie) = self.cookies.pop_front() else {
            return Ok(None);
        };
        let uid: [u8; UID_LEN] = random()?;
        let mut nonce = vec![0; self.aead.nonce_len()];
        getrandom::fill(&mut nonce).map_err(|_e| Error::RandomUnavailable)?;

        let mut packet = Vec::with_capacity(MAX_REQUEST);
        packet.extend(header.encode());
        let fail = || Error::KeProtocol;
        push_extension(&mut packet, UNIQUE_IDENTIFIER, &uid).ok_or_else(fail)?;
        push_extension(&mut packet, COOKIE, &cookie).ok_or_else(fail)?;
        let cookie_field = packet.len().saturating_sub(HEADER_LEN + UID_LEN + 4);
        // Lengths, nonce, tag, field header.
        let authenticator = self
            .aead
            .nonce_len()
            .next_multiple_of(4)
            .saturating_add(TAG_LEN + 8);
        let room = MAX_REQUEST.saturating_sub(packet.len().saturating_add(authenticator));
        let placeholders = MAX_COOKIES
            .saturating_sub(1)
            .saturating_sub(self.cookies.len())
            .min(room.checked_div(cookie_field).unwrap_or_default());
        cookie.fill(0);
        for _ in 0..placeholders {
            push_extension(&mut packet, COOKIE_PLACEHOLDER, &cookie).ok_or_else(fail)?;
        }

        let tag = self.c2s.seal(&nonce, &packet, &[]).ok_or_else(fail)?;
        let mut body = Vec::with_capacity(authenticator);
        body.extend(
            u16::try_from(nonce.len())
                .map_err(|_e| fail())?
                .to_be_bytes(),
        );
        body.extend(u16::try_from(tag.len()).map_err(|_e| fail())?.to_be_bytes());
        body.extend(&nonce);
        body.resize(body.len().next_multiple_of(4), 0);
        body.extend(&tag);
        push_extension(&mut packet, AUTHENTICATOR, &body).ok_or_else(fail)?;
        Ok(Some((packet, uid)))
    }

    /// Authenticates a response to the request with `uid`, storing its cookies
    /// (RFC 8915 §5.7). Fields after the authenticator are unauthenticated and ignored.
    pub(crate) fn verify(&mut self, packet: &[u8], uid: &[u8; UID_LEN]) -> Verdict {
        let Some((header, rest)) = Header::decode(packet) else {
            return Verdict::Invalid;
        };
        let Some(fields) = extensions(rest) else {
            return Verdict::Invalid;
        };
        let authenticator = fields.iter().find(|field| field.kind == AUTHENTICATOR);
        let end = authenticator.map_or(usize::MAX, |field| field.start);
        let echoed = fields.iter().any(|field| {
            field.kind == UNIQUE_IDENTIFIER && field.start < end && field.value == uid
        });
        let Some(authenticator) = authenticator.filter(|_| echoed) else {
            return if echoed && header.kiss_code() == Some(*b"NTSN") {
                Verdict::Nak
            } else {
                Verdict::Invalid
            };
        };

        let Some(plaintext) = self.open(packet, authenticator.start, authenticator.value) else {
            return Verdict::Invalid;
        };
        let Some(inner) = extensions(&plaintext) else {
            return Verdict::Invalid;
        };
        self.store(
            inner
                .iter()
                .filter(|field| field.kind == COOKIE && !field.value.is_empty())
                .map(|field| field.value.to_vec())
                .collect(),
        );
        self.answered = true;
        Verdict::Valid(header)
    }

    /// Decrypts the authenticator at `start` (relative to the end of the header), whose
    /// associated data is everything before it.
    fn open(&self, packet: &[u8], start: usize, value: &[u8]) -> Option<Vec<u8>> {
        let aad = packet.get(..HEADER_LEN.checked_add(start)?)?;
        let (&[n0, n1, c0, c1], body) = value.split_first_chunk::<4>()?;
        let nonce_len = usize::from(u16::from_be_bytes([n0, n1]));
        let ciphertext_len = usize::from(u16::from_be_bytes([c0, c1]));
        let nonce = body.get(..nonce_len)?;
        let ciphertext_start = nonce_len.next_multiple_of(4);
        let ciphertext =
            body.get(ciphertext_start..ciphertext_start.checked_add(ciphertext_len)?)?;
        self.s2c.open(nonce, aad, ciphertext)
    }

    /// Drops every cookie, so the session is replaced at the next query.
    pub(crate) fn discard_cookies(&mut self) {
        self.cookies.clear();
    }

    fn store(&mut self, cookies: Vec<Vec<u8>>) {
        self.cookies
            .extend(cookies.into_iter().filter(|c| c.len() <= MAX_COOKIE_LEN));
        let excess = self.cookies.len().saturating_sub(MAX_COOKIES);
        self.cookies.drain(..excess);
    }
}

/// Per-server sessions and key exchange backoff, shared by a client's queries.
#[derive(Debug, Default)]
pub(crate) struct Sessions(Mutex<HashMap<(String, u16), Entry>>);

#[derive(Debug, Default)]
struct Entry {
    session: Option<Session>,
    /// Failed key exchanges and sessions spent without a valid response, since the last
    /// valid response.
    failures: u32,
    retry_at: Option<Instant>,
}

impl Sessions {
    /// Takes `server`'s cached session, or establishes a new one.
    pub(crate) async fn take(&self, server: &Server, config: &NtsConfig) -> Result<Session, Error> {
        let cached = self.update(server, |entry| {
            if let Some(session) = entry.session.take().filter(|s| !s.cookies.is_empty()) {
                return Ok(Some(session));
            }
            match entry
                .retry_at
                .map(|at| at.saturating_duration_since(Instant::now()))
            {
                Some(wait) if !wait.is_zero() => Err(Error::KeBackoff(wait)),
                _ => Ok(None),
            }
        })?;
        if let Some(session) = cached {
            return Ok(session);
        }
        let result = timeout(config.timeout, ke::establish(server, config))
            .await
            .unwrap_or(Err(Error::NoResponse));
        if result.is_err() {
            self.failed(server);
        }
        result
    }

    /// Returns a session after use. One that produced a valid response resets the
    /// backoff (RFC 8915 §4.2); one spent without any counts as a failed key exchange, so
    /// a server that only NAKs or never answers cannot drive a loop of key exchanges
    /// (RFC 8915 §5.7).
    pub(crate) fn put(&self, server: &Server, session: Session) {
        if !session.answered && session.cookies.is_empty() {
            return self.failed(server);
        }
        self.update(server, |entry| {
            if session.answered {
                entry.failures = 0;
                entry.retry_at = None;
            }
            if !session.cookies.is_empty()
                && (session.answered || !entry.session.as_ref().is_some_and(|s| s.answered))
            {
                entry.session = Some(session);
            }
        });
    }

    /// Records a failed key exchange, or a session spent without a valid response.
    fn failed(&self, server: &Server) {
        self.update(server, |entry| {
            // Another query may have returned a working session in the meantime.
            if entry.session.as_ref().is_some_and(|s| s.answered) {
                return;
            }
            entry.failures = entry.failures.saturating_add(1);
            entry.retry_at = Instant::now().checked_add(ke::backoff(entry.failures));
        });
    }

    fn update<T>(&self, server: &Server, change: impl FnOnce(&mut Entry) -> T) -> T {
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let endpoint = (server.host.to_ascii_lowercase(), server.port);
        change(entries.entry(endpoint).or_default())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::net::SocketAddr;

    use super::{MAX_COOKIES, NtsConfig, Sessions, Verdict};
    use crate::error::Error;
    use crate::packet::Header;
    use crate::servers::Server;
    use crate::test_fixtures::{FakeNts, session_pair};

    #[test]
    fn requests_authenticate_and_replenish_cookies() {
        let (mut client, server) = session_pair();
        let header = Header::client(rand::random());
        let (request, uid) = client.request(&header).unwrap().unwrap();
        assert!(request.len() <= super::MAX_REQUEST);
        assert_eq!(client.cookies.len(), MAX_COOKIES - 1);

        let response = server.respond(&request).unwrap();
        // A response for another request, a tampered one, and finally the real one.
        assert_eq!(client.verify(&response, &rand::random()), Verdict::Invalid);
        let mut tampered = response.clone();
        tampered[rand::random_range(0..48)] ^= 1;
        assert_eq!(client.verify(&tampered, &uid), Verdict::Invalid);
        assert!(matches!(client.verify(&response, &uid), Verdict::Valid(_)));
        assert_eq!(client.cookies.len(), MAX_COOKIES);
        assert_eq!(client.addr, SocketAddr::from(([127, 0, 0, 1], 123)));
    }

    #[test]
    fn recognizes_an_nts_nak() {
        let (mut client, _server) = session_pair();
        let (request, uid) = client
            .request(&Header::client(rand::random()))
            .unwrap()
            .unwrap();
        assert_eq!(client.verify(&FakeNts::nak(&request), &uid), Verdict::Nak);
        assert_eq!(
            client.verify(&FakeNts::nak(&request), &rand::random()),
            Verdict::Invalid
        );
    }

    #[tokio::test]
    async fn sessions_spent_unanswered_back_off() {
        let sessions = Sessions::default();
        let server = Server::nts("localhost");

        let (mut spent, _) = session_pair();
        spent.discard_cookies();
        sessions.put(&server, spent);
        let alias = Server {
            prefer: true,
            ..Server::nts("LOCALHOST")
        };
        let retry = sessions.take(&alias, &NtsConfig::default()).await;
        assert!(matches!(retry, Err(Error::KeBackoff(_))), "{retry:?}");

        // One authentic response resets the backoff, even once the cookies run out.
        let (mut answered, fake) = session_pair();
        let (request, uid) = answered
            .request(&Header::client(rand::random()))
            .unwrap()
            .unwrap();
        let response = fake.respond(&request).unwrap();
        assert!(matches!(
            answered.verify(&response, &uid),
            Verdict::Valid(_)
        ));
        sessions.put(&server, answered);
        sessions.failed(&alias);
        let mut cached = sessions.take(&server, &NtsConfig::default()).await.unwrap();
        assert!(cached.answered);
        cached.discard_cookies();
        sessions.put(&server, cached);
        sessions.update(&server, |entry| {
            assert_eq!((entry.failures, entry.retry_at), (0, None));
        });
    }
}
