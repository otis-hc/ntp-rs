//! The crate's error type.

use std::fmt;
use std::time::Duration;

/// Errors produced by this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A hostname resolved to no address.
    Resolve,
    /// No valid response arrived before the timeout, or the system clock was stepped after
    /// the last one.
    NoResponse,
    /// The server is not synchronized: leap indicator 3, stratum 16 or above, or an
    /// implausible header (RFC 5905 §8).
    Unsynchronized,
    /// The server sent a `DENY` or `RSTR` Kiss-o'-Death: stop querying it (RFC 5905 §7.4).
    Denied,
    /// The server sent a `RATE` Kiss-o'-Death: query it less often (RFC 5905 §7.4).
    RateLimited,
    /// Every exchange took longer than the server's
    /// [`max_delay`](crate::Server::max_delay).
    DelayExceeded,
    /// Fewer servers survived selection than
    /// [`Config::min_servers`](crate::Config::min_servers).
    TooFewServers {
        /// The number of servers whose time was accepted.
        answered: usize,
        /// The number required.
        required: usize,
    },
    /// No majority of servers agreed on the time (RFC 5905 §11.2.1).
    NoMajority,
    /// The OS random source was unavailable.
    RandomUnavailable,
    /// NTS was requested, but the crate was built without the `nts` feature.
    NtsUnavailable,
    /// The NTS-KE TLS connection failed: connection, handshake or certificate.
    Tls(String),
    /// A server could not listen on its address, such as for lack of the permission to use
    /// a port below 1024.
    Listen(String),
    /// A certificate chain or private key cannot be used for NTS-KE.
    Certificate(String),
    /// The NTS-KE server answered with an Error record (RFC 8915 §4.1.3).
    KeServerError(u16),
    /// The NTS-KE server answered with a Warning record (RFC 8915 §4.1.4).
    KeServerWarning(u16),
    /// The NTS-KE response was malformed, or offered no protocol or AEAD algorithm in
    /// common.
    KeProtocol,
    /// An NTS-KE attempt failed recently, or its session got no valid response; retry
    /// after this long (RFC 8915 §4.2).
    KeBackoff(Duration),
    /// The server could not use the NTS cookie (`NTSN` kiss code, RFC 8915 §5.7). The
    /// session's cookies are discarded and a later query runs a fresh key exchange,
    /// immediately if the session had produced a valid response, otherwise once the
    /// backoff allows.
    NtsNak,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Resolve => f.write_str("hostname resolved to no address"),
            Self::NoResponse => f.write_str("no valid response from the server"),
            Self::Unsynchronized => f.write_str("server is not synchronized"),
            Self::Denied => f.write_str("server denied access (Kiss-o'-Death)"),
            Self::RateLimited => f.write_str("server asked to slow down (Kiss-o'-Death)"),
            Self::DelayExceeded => f.write_str("round trip longer than the maximum delay"),
            Self::TooFewServers { answered, required } => {
                write!(f, "{answered} servers answered, {required} required")
            }
            Self::NoMajority => f.write_str("no majority of servers agree on the time"),
            Self::RandomUnavailable => f.write_str("OS random source unavailable"),
            Self::NtsUnavailable => f.write_str("built without NTS support"),
            Self::Tls(reason) => write!(f, "NTS-KE TLS failure: {reason}"),
            Self::Listen(reason) => write!(f, "cannot listen: {reason}"),
            Self::Certificate(reason) => write!(f, "unusable NTS-KE certificate: {reason}"),
            Self::KeServerError(code) => write!(f, "NTS-KE server error {code}"),
            Self::KeServerWarning(code) => write!(f, "NTS-KE server warning {code}"),
            Self::KeProtocol => f.write_str("invalid NTS-KE response"),
            Self::KeBackoff(wait) => {
                write!(f, "NTS-KE failed recently; retry in {}s", wait.as_secs())
            }
            Self::NtsNak => f.write_str("server rejected the NTS cookie"),
        }
    }
}

impl std::error::Error for Error {}
