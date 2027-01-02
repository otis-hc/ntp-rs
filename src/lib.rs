//! An [NTP] and [NTS] client and server on `tokio`: precise time from several servers,
//! authenticated with Network Time Security.
//!
//! - Both sides of `NTPv4` ([RFC 5905]) and NTS ([RFC 8915]).
//! - The client is on by default, the server needs the `server` feature.
//! - Measures the clock. Setting it and scheduling queries are left to the caller.
//! - Without NTS, depends only on `tokio`, `getrandom` and, on Linux, `nix`.
//!
//! # Quick start
//!
//! ## Client
//!
//! ```toml
//! [dependencies]
//! ntp-rs = "0.2"
//! tokio = { version = "1", features = ["macros", "rt"] }
//! ```
//!
//! ```no_run
//! # #[cfg(feature = "client")]
//! # async fn run() -> Result<(), ntp_rs::Error> {
//! use ntp_rs::{Client, Config};
//!
//! let time = Client::new(Config::default()).measure_well_known().await?;
//! println!("offset {} ± {:?}, now {:?}", time.offset, time.root_distance, time.now());
//! # Ok(())
//! # }
//! ```
//!
//! - [`Measurement::offset`]: apply it with the privilege and slewing policy the system needs.
//! - [`Measurement::now`]: the corrected time, without touching the clock.
//! - [`Client::query`]: one server's [`Sample`], without selection.
//!
//! ## Server
//!
//! Enable `server` to answer NTP requests with [`TimeServer`]. With the default `glomar`
//! backend, [`KeServer`] can also issue NTS cookies. This example assumes a GPS receiver
//! disciplines the system clock.
//!
//! ```no_run
//! # #[cfg(all(feature = "server", feature = "nts"))]
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use ntp_rs::{KeServer, Reference, TimeServer};
//!
//! let server = TimeServer::new(Reference::system(1, *b"GPS\0"));
//! let chain = std::fs::read("fullchain.pem")?;
//! let key = std::fs::read("privkey.pem")?;
//! let ke = KeServer::new(&server, &chain, &key)?;
//! tokio::try_join!(
//!     server.listen("0.0.0.0:123".parse()?),
//!     ke.listen("0.0.0.0:4460".parse()?),
//! )?;
//! # Ok(())
//! # }
//! ```
//!
//! With both `client` and `server`, you can serve measured time without setting the
//! system clock. Refresh the measurement after a leap second or system suspend.
//! See [`Reference::measured`] for details.
//!
//! ```no_run
//! # #[cfg(all(feature = "client", feature = "server"))]
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use std::time::Duration;
//! use ntp_rs::{Client, Config, Reference, TimeServer};
//!
//! let server = TimeServer::new(Reference::unsynchronized());
//! let follow = async {
//!     let client = Client::new(Config::default());
//!     loop {
//!         if let Ok(time) = client.measure_well_known().await {
//!             server.set_reference(Reference::measured(&time));
//!         }
//!         tokio::time::sleep(Duration::from_secs(64)).await;
//!     }
//! };
//! let addr = "0.0.0.0:123".parse()?;
//! tokio::select! {
//!     result = server.clone().listen(addr) => result?,
//!     () = follow => {}
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # API by task
//!
//! | Task | Item |
//! |---|---|
//! | Measure once with the built-in servers | [`Client::measure_well_known`] |
//! | Measure once with your servers and pools | [`Client::measure`] |
//! | Keep a set of sources across measurements | [`Sources`] |
//! | Pick servers | [`Server::nts`], [`Server::ntp`], [`Server::pool`], [`servers::pool_zone`] |
//! | Built-in server lists | [`servers::nts`], [`servers::ntp`] |
//! | Tune the measurement | [`Config`], [`SourcesConfig`] |
//! | Tune NTS-KE | [`NtsConfig`] |
//! | Run a server | [`TimeServer::new`], [`TimeServer::listen`], [`TimeServer::serve`] |
//! | Tell it the time | [`Reference`], [`TimeServer::set_reference`] |
//! | Add NTS to it | [`KeServer::new`], [`KeServer::listen`], [`KeServer::serve`] |
//! | Renew its certificate | [`KeServer::set_certificate`] |
//!
//! # How a measurement works
//!
//! [`Client::measure`] runs these steps. Defaults are from [`Config::default`].
//!
//! | Step | What happens | Default | Spec |
//! |---|---|---|---|
//! | Resolve | A pool counts as each address it resolves to | up to [`servers::POOL_SOURCES`] (4) | — |
//! | Query | All servers concurrently, a burst each | — | — |
//! | Burst | [`Config::samples`] exchanges, [`Config::interval`] apart | 4, 2 s | RFC 5905 §13 |
//! | Check | Packet sanity tests, Kiss-o'-Death codes | — | RFC 5905 §8, §7.4 |
//! | Clock filter | Each server keeps the exchange with the smallest half delay plus 15 µs per second of age | — | RFC 5905 §10 |
//! | Eligibility | Root distance over [`Config::max_distance`] is dropped | 1 s | RFC 5905 `MAXDIST` |
//! | Selection | Intersection algorithm drops falsetickers | — | RFC 5905 §11.2.1 |
//! | Quorum | Fewer than [`Config::min_servers`] survivors is an error | 3 | — |
//! | Combine | Survivors within 3× the reference's root distance, averaged by inverse root distance | — | RFC 5905 §11.2.3, chrony `combinelimit` |
//!
//! - **Reference:** the survivor with the lowest root distance, plus
//!   [`Config::stratum_weight`] (1 ms) per stratum above the lowest (chrony `stratumweight`).
//! - **One vote per address:** however many names or pools lead to it.
//! - **Leap second:** reported only when a majority of survivors announce it.
//! - **Duration:** about 8 s, at most 15 s. A slow server gets fewer exchanges instead of
//!   holding up the others.
//! - **Clock steps:** exchanges from before a step of the system clock, or a suspend, during
//!   the measurement are dropped.
//! - **Path asymmetry:** no NTP client can measure it. [`Sample::root_distance`] bounds it.
//!
//! # Long-running use
//!
//! [`Sources`] keeps a set of sources at strength across measurements. Defaults are from
//! [`SourcesConfig::default`].
//!
//! | Behavior | Setting | Default |
//! |---|---|---|
//! | First measurement probes every server and pool member, then keeps the closest | [`SourcesConfig::max_sources`] | 8 |
//! | Ban after consecutive timeouts, falseticker verdicts or root distance over `max_distance` | [`SourcesConfig::max_strikes`] | 3 |
//! | Ban length; a `DENY` or `RSTR` Kiss-o'-Death bans at once | [`SourcesConfig::ban`] | 1 h |
//! | Exchanges kept per source for the clock filter | [`SourcesConfig::history`] | 8 (RFC 5905 `NSTAGE`) |
//!
//! Banned sources are replaced by the best spares, then by new pool members from a fresh
//! lookup. After correcting the clock, report it through [`Sources::clock_adjusted`] so
//! the kept history stays valid.
//!
//! ```no_run
//! # #[cfg(feature = "client")]
//! # async fn run() -> Result<(), ntp_rs::Error> {
//! use std::time::Duration;
//! use ntp_rs::{Client, Config, Sources, SourcesConfig, servers};
//!
//! let mut list = ["de", "nl", "europe"].map(servers::pool_zone).to_vec();
//! # #[cfg(feature = "nts")]
//! list.extend(servers::nts());
//! let client = Client::new(Config::default());
//! let mut sources = Sources::new(client, list, SourcesConfig::default());
//! loop {
//!     let time = sources.measure().await?;
//!     // Step or slew the clock by `time.offset`, then:
//!     sources.clock_adjusted(time.offset);
//!     tokio::time::sleep(Duration::from_secs(64)).await;
//! }
//! # }
//! ```
//!
//! # Per-server options
//!
//! [`Server`] takes chrony's per-server options:
//!
//! | Field | chrony | Effect |
//! |---|---|---|
//! | [`prefer`](Server::prefer) | `prefer` | When any preferred server survives, only preferred ones are averaged |
//! | [`noselect`](Server::noselect) | `noselect` | Queried, but kept out of selection |
//! | [`trust`](Server::trust) | `trust` | When any trusted server answers, the trusted alone make the majority |
//! | [`min_stratum`](Server::min_stratum) | `minstratum` | Lowest stratum the server is taken to have |
//! | [`max_delay`](Server::max_delay) | `maxdelay` | Exchanges with a longer round trip are discarded |
//!
//! ```
//! # #[cfg(feature = "client")]
//! # {
//! use std::time::Duration;
//! use ntp_rs::Server;
//!
//! let lab = Server {
//!     prefer: true,
//!     trust: true,
//!     max_delay: Some(Duration::from_millis(5)),
//!     ..Server::ntp("ntp.lab.example")
//! };
//! let monitor = Server { noselect: true, ..Server::ntp("ntp.example") };
//! let backup = Server { min_stratum: 3, ..Server::ntp("backup.example") };
//! # let _ = (lab, monitor, backup);
//! # }
//! ```
//!
//! # Built-in servers
//!
//! Five independent operators per list, none smearing leap seconds.
//!
//! | Operator | [`servers::nts`] | [`servers::ntp`] |
//! |---|---|---|
//! | Cloudflare | —² | `time.cloudflare.com` |
//! | DFM | `time.dfm.dk` | — |
//! | Netnod | `nts.netnod.se`¹ | `ntp.se` |
//! | PTB | `ptbtime1.ptb.de`¹ | `ptbtime1.ptb.de` |
//! | SIDN Labs | `nts.time.nl` | `ntp.time.nl` |
//! | System76 / NIST | `virginia.time.system76.com`¹ | `time.nist.gov` |
//!
//! - ¹ = refuses the key exchange with the `aws-lc-rs` backend (no
//!   `AEAD_AES_SIV_CMAC_256`). The two servers left are under the default
//!   [`Config::min_servers`], so [`Client::measure_well_known`] fails with that backend.
//! - ² = its certificate has a P-256 key, see [NTS](#nts).
//!
//! # Server behavior
//!
//! | Request | Response |
//! |---|---|
//! | Client mode, versions 1 to 4 | The time, in the same version |
//! | The same, while the [`Reference`] is not synchronized | Leap indicator 3, stratum 0, kiss code `INIT` |
//! | NTS, authentic | One replacement cookie plus one per valid placeholder, up to eight total |
//! | NTS, with a cookie or authenticator that is not valid | NTS NAK, kiss code `NTSN` |
//! | A message authentication code of a symmetric key | The time, without one |
//! | Any other mode or version, or over 2048 bytes | None |
//!
//! - A UDP response is never longer than its request.
//! - **Arrival time:** from the kernel on Linux (`SO_TIMESTAMPNS`), otherwise taken after the
//!   receive call.
//! - **Cookie keys:** replaced daily, and accepted for three days (RFC 8915 §6). They are kept
//!   in memory only: after a restart, clients get a NAK and run a new key exchange.
//!   Expired ones are erased with the next cookie issued.
//! - **Transmit time:** taken after an NTS request is checked and its new cookies are made. Only
//!   the encryption of the response comes after it.
//! - **Key exchanges:** up to 512 at once for a [`KeServer`] and its clones, 16 of them per IPv4
//!   address or IPv6 /48. Further connections from there are closed.
//! - **Key exchange timeouts:** five seconds for the handshake and request, then five for the
//!   response.
//!
//! ## Not supported
//!
//! - Rate limiting (`RATE` Kiss-o'-Death) and access lists: use a firewall.
//! - Protection from distributed floods of key exchanges: idle connections from 32 addresses
//!   can hold all 512 slots, which delays other key exchanges, but not NTP.
//! - Key exchanges behind a TCP proxy at a high rate: all clients share the proxy's limit of 16.
//! - Cookies shared between processes or hosts: the [`KeServer`] and its [`TimeServer`] are
//!   in the same process.
//! - Symmetric keys, symmetric and broadcast modes, interleaved mode and `NTPv5`.
//!
//! # NTS
//!
//! Both sides:
//!
//! - **Key exchange:** TLS 1.3, port [`servers::NTS_KE_PORT`] (4460).
//! - **Elliptic curves:** 384 bits or more. [NIST] deprecates smaller ones and disallows
//!   them after 2027. P-256 and X25519 are refused in key exchange. The client refuses P-256
//!   and Ed25519 in certificates, chains and handshakes. The server takes only P-384, P-521
//!   and RSA keys, but does not check the rest of its chain.
//! - **Hybrid key exchange:** X25519 and P-256 are used only together with ML-KEM, as
//!   NIST allows.
//! - **AEAD:** `AEAD_AES_SIV_CMAC_256`, `AEAD_AES_128_GCM_SIV`. For the latter, chrony's
//!   compliant exporter context is negotiated. The server prefers the former.
//!
//! The client:
//!
//! - **Cookies:** single use, so requests are unlinkable.
//! - **Errors:** NTS NAK handling and key exchange backoff (RFC 8915 §4.2). A session
//!   spent without a valid response counts as a failed key exchange, so a server that
//!   only NAKs or never answers cannot drive a loop of key exchanges (RFC 8915 §5.7).
//! - **Certificates:** checked against Mozilla's roots (`webpki-roots`) unless
//!   [`NtsConfig::roots`] is set.
//! - **Bootstrapping:** [`NtsConfig::verify_time`] checks certificates at a supplied time
//!   when the local clock cannot be trusted (RFC 8915 §8.5).
//! - **Key material:** per session; the TLS exporter buffer is wiped after use.
//!
//! # Feature flags
//!
//! | Feature | Default | Effect |
//! |---|---|---|
//! | `client` | yes | [`Client`], [`Sources`] and everything to configure them |
//! | `server` | no | [`TimeServer`], [`Reference`] and, with NTS, [`KeServer`] |
//! | `glomar` | yes | NTS with [glomar](https://docs.rs/glomar) and [glomar-rustls](https://docs.rs/glomar-rustls). Both AEADs. |
//! | `aws-lc-rs` | no | NTS with [aws-lc-rs](https://docs.rs/aws-lc-rs). Takes precedence over `glomar`. `AEAD_AES_128_GCM_SIV` only. |
//! | `nts` | via a backend | Enables NTS. Without it, only plain NTP is available. |
//!
//! - At least one of `client` and `server` must be enabled.
//! - RFC 8915 requires servers to support `AEAD_AES_SIV_CMAC_256`. A [`KeServer`] with the
//!   `aws-lc-rs` backend does not, and gives no cookies to clients that offer nothing else.
//!
//! # Accuracy
//!
//! These are the client's. For the server, see [Server behavior](#server-behavior).
//!
//! - **Linux:** the kernel timestamps each request as it leaves and each response as it
//!   arrives (`SO_TIMESTAMPING`, software). Scheduling delays stay out of the measurement.
//! - **Elsewhere:** timestamps are taken around the send and receive calls.
//! - **T4:** taken from the monotonic clock, so a clock step mid-exchange does no harm.
//! - **Arithmetic:** 2^-32 s fixed point.
//!
//! # Privacy
//!
//! - Only the version, mode and a random transmit timestamp are set in the request header
//!   ([draft-ietf-ntp-data-minimization]).
//! - The transmit timestamp doubles as a 64-bit anti-spoofing cookie.
//! - Each request leaves from a fresh random port ([RFC 9109]).
//!
//! # Security
//!
//! - Plain NTP is unauthenticated: an on-path attacker can shift the time. Prefer NTS
//!   servers, and several of them.
//! - [`Config::min_servers`] (3) lets the intersection algorithm outvote one lying server.
//!
//! [NIST]: https://csrc.nist.gov/projects/crypto-transitions/timelines
//! [NTP]: https://www.ntp.org/
//! [NTS]: https://www.rfc-editor.org/rfc/rfc8915
//! [RFC 5905]: https://www.rfc-editor.org/rfc/rfc5905
//! [RFC 8915]: https://www.rfc-editor.org/rfc/rfc8915
//! [RFC 9109]: https://www.rfc-editor.org/rfc/rfc9109
//! [draft-ietf-ntp-data-minimization]: https://datatracker.ietf.org/doc/draft-ietf-ntp-data-minimization/

#![cfg_attr(docsrs, feature(doc_cfg))]
// The crate docs link to both sides, and to NTS.
#![cfg_attr(
    not(all(feature = "client", feature = "server", feature = "nts")),
    allow(rustdoc::broken_intra_doc_links)
)]

#[cfg(not(any(feature = "client", feature = "server")))]
compile_error!("enable the `client` or `server` feature, or both");

#[cfg(feature = "client")]
mod client;
#[cfg(feature = "client")]
mod clock;
#[cfg(feature = "nts")]
mod crypto;
mod error;
#[cfg(target_os = "linux")]
mod kernel;
#[cfg(feature = "nts")]
mod nts;
mod packet;
#[cfg(feature = "server")]
mod server;
mod time;

#[cfg(all(test, feature = "client"))]
mod test_fixtures;

#[cfg(all(feature = "client", feature = "nts"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "client", feature = "nts"))))]
pub use client::nts::NtsConfig;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub use client::{
    Client, Config,
    sample::Sample,
    select::Measurement,
    servers::{self, Server, ServerKind},
    sources::{Source, SourceState, Sources, SourcesConfig},
};
pub use error::Error;
#[cfg(all(feature = "server", feature = "nts"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "server", feature = "nts"))))]
pub use server::KeServer;
#[cfg(feature = "server")]
#[cfg_attr(docsrs, doc(cfg(feature = "server")))]
pub use server::{Reference, TimeServer};
pub use time::{Leap, Offset};

#[cfg(any(feature = "client", feature = "nts"))]
fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_e| Error::RandomUnavailable)?;
    Ok(bytes)
}
