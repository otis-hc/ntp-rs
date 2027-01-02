//! Answering NTP requests, and running the NTS key exchange for them.

use std::net::SocketAddr;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::sleep;

use crate::error::Error;
use crate::packet::{Header, MODE_CLIENT, VERSION};
use reference::nanos;

#[cfg(feature = "nts")]
mod clients;
#[cfg(feature = "nts")]
mod cookies;
#[cfg(feature = "nts")]
mod ke;
#[cfg(feature = "nts")]
mod nts;
mod reference;
#[cfg(feature = "client")]
mod refid;

#[cfg(feature = "nts")]
pub use ke::KeServer;
pub use reference::Reference;

/// Longer requests are ignored. NTS clients stay below 1280 bytes (RFC 8915 §5.7).
const MAX_REQUEST: usize = 2048;
/// Fits every datagram: on Windows, reading a longer one is an error.
const RECEIVE_BUFFER: usize = 1 << 16;
/// The pause after a socket error, such as a lack of memory or file descriptors.
const ERROR_PAUSE: Duration = Duration::from_millis(100);

/// An `NTPv4` server that serves the time of its [`Reference`].
///
/// - Keeps no state per client. Clones are cheap and share the reference.
/// - Limits each UDP reply to the size of the request.
/// - Answers client requests only, of versions 1 to 4. Control (mode 6), private (mode 7),
///   symmetric and broadcast packets are ignored.
/// - Takes arrival times from the kernel on Linux.
/// - Answers NTS requests once a `KeServer` hands out cookies for it (`nts` feature).
///
/// # Example
///
/// ```no_run
/// use ntp_rs::{Reference, TimeServer};
///
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// // Something else, such as gpsd and chrony, keeps the system clock right.
/// let server = TimeServer::new(Reference::system(1, *b"GPS\0"));
/// server.listen("0.0.0.0:123".parse()?).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct TimeServer {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    reference: RwLock<Reference>,
    #[cfg(feature = "nts")]
    cookies: cookies::CookieKeys,
}

impl TimeServer {
    /// Creates a server for the time of `reference`.
    #[must_use]
    pub fn new(reference: Reference) -> Self {
        Self {
            inner: Arc::new(Inner {
                reference: RwLock::new(reference),
                #[cfg(feature = "nts")]
                cookies: cookies::CookieKeys::default(),
            }),
        }
    }

    /// Replaces the reference, for all clones, while they are serving.
    pub fn set_reference(&self, reference: Reference) {
        *self
            .inner
            .reference
            .write()
            .unwrap_or_else(PoisonError::into_inner) = reference;
    }

    /// Answers requests on `addr`, usually port 123, until the future is dropped.
    ///
    /// To listen on several addresses, call this on a clone for each. On a host with
    /// several addresses of its own, prefer them over `0.0.0.0` or `[::]`, as responses
    /// could otherwise leave from another one.
    ///
    /// # Errors
    ///
    /// [`Error::Listen`] if `addr` cannot be bound. Once bound, it never returns.
    pub async fn listen(self, addr: SocketAddr) -> Result<(), Error> {
        let socket = UdpSocket::bind(addr)
            .await
            .map_err(|err| Error::Listen(format!("{addr}/udp: {err}")))?;
        self.serve(socket).await;
        Ok(())
    }

    /// As [`listen`](Self::listen), on a socket that is already bound: to drop privileges
    /// after binding port 123, to let the OS choose the port, or for socket options.
    pub async fn serve(self, socket: UdpSocket) {
        #[cfg(target_os = "linux")]
        crate::kernel::enable_arrivals(&socket);
        let mut request = vec![0; RECEIVE_BUFFER];
        let mut response = Vec::new();
        loop {
            match receive(&socket, &mut request).await {
                Ok((len, client, age)) if len <= MAX_REQUEST => {
                    let request = request.get(..len).unwrap_or_default();
                    if self.respond(request, age, &mut response).is_some() {
                        // Waiting for a full send buffer would make the transmit time wrong.
                        let _lost = socket.try_send_to(&response, client);
                    }
                }
                Ok(_) => {}
                // Windows reports that an earlier client's port was closed.
                Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset => {}
                Err(_) => sleep(ERROR_PAUSE).await,
            }
        }
    }

    /// Writes the response to a `request` that arrived `age` ago. `None` if it gets none.
    fn respond(&self, request: &[u8], age: Duration, response: &mut Vec<u8>) -> Option<()> {
        let reference = *self
            .inner
            .reference
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let received = reference.now().saturating_sub(nanos(age));
        let (header, _) = Header::decode(request)?;
        if header.mode != MODE_CLIENT || !(1..=VERSION).contains(&header.version) {
            return None;
        }

        response.clear();
        #[cfg(not(feature = "nts"))]
        response.extend(reference.respond(&header, received).encode());
        #[cfg(feature = "nts")]
        {
            use crate::nts::push_authenticator;
            use nts::Protection;

            let now = tokio::time::Instant::now();
            let protection = nts::check(request, &self.inner.cookies, now)?;
            // Taken as late as possible: only its own encryption still delays the response.
            let header = reference.respond(&header, received);
            match protection {
                Protection::Plain(uid) => {
                    response.extend(header.encode());
                    if let Some(uid) = uid {
                        nts::echo(response, uid)?;
                    }
                }
                Protection::Refused(uid) => {
                    response.extend(nts::refuse(header).encode());
                    nts::echo(response, uid)?;
                }
                Protection::Authentic { uid, s2c, cookies } => {
                    response.extend(header.encode());
                    nts::echo(response, uid)?;
                    push_authenticator(response, &s2c, &cookies).ok()?;
                }
            }
        }
        // Holds for every well-formed request, and keeps the others from amplifying.
        (response.len() <= request.len()).then_some(())
    }
}

/// Reads one datagram: its length, its sender, and how long ago it arrived.
#[cfg(not(target_os = "linux"))]
async fn receive(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, Duration)> {
    let (len, client) = socket.recv_from(buf).await?;
    Ok((len, client, Duration::ZERO))
}

#[cfg(target_os = "linux")]
async fn receive(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, Duration)> {
    use crate::time::unix_nanos;
    use std::time::SystemTime;
    use tokio::io::Interest;

    // Ignore implausible ages after a clock step.
    const MAX_QUEUED: i128 = 1_000_000_000;
    let (len, client, arrival) = socket
        .async_io(Interest::READABLE, || crate::kernel::recv_from(socket, buf))
        .await?;
    let age = arrival
        .map(|arrival| unix_nanos(SystemTime::now()).saturating_sub(arrival))
        .filter(|age| (0..=MAX_QUEUED).contains(age))
        .and_then(|age| u64::try_from(age).ok())
        .map(Duration::from_nanos)
        .unwrap_or_default();
    Ok((len, client, age))
}

#[cfg(test)]
mod tests;
