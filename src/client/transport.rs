//! One request/response exchange over UDP, timestamped as close to the wire as the
//! platform allows: by the kernel on departure and arrival where supported (Linux),
//! otherwise around the send and receive calls.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

#[cfg(target_os = "linux")]
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};

use crate::clock::Clocks;
use crate::error::Error;
use crate::packet::{Header, MODE_SERVER, VERSION};
use crate::time::{timestamp, unix_nanos};

#[cfg(target_os = "linux")]
use crate::kernel;

const MAX_PACKET: usize = 2048;
/// Keeps the deadline within the range of `Instant`, whatever the configured timeout.
const MAX_WAIT: Duration = Duration::from_hours(24);

/// A response accepted for a request, with the local send and receive timestamps.
pub(super) struct Exchange {
    pub(super) header: Header,
    pub(super) t1: u64,
    pub(super) t4: u64,
    pub(super) received: Clocks,
}

/// Sends `request` from a fresh random port (RFC 9109) and waits up to `wait` for a
/// response that echoes `transmit` and that `accept` approves.
///
/// `accept` returns `None` to discard a datagram (a spoof, or a reply to an earlier
/// request) and keep waiting. T4 is the send time plus the monotonic time elapsed, so a
/// step of the system clock during the exchange cannot distort the delay. Kernel
/// departure and arrival stamps replace T1 and T4 where available.
pub(super) async fn exchange(
    target: SocketAddr,
    request: &[u8],
    transmit: u64,
    wait: Duration,
    mut accept: impl FnMut(&[u8]) -> Option<Header>,
) -> Result<Exchange, Error> {
    let local = if target.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    let socket = UdpSocket::bind(local)
        .await
        .map_err(|_e| Error::NoResponse)?;
    // Connected, so the kernel drops datagrams from any other source.
    socket
        .connect(target)
        .await
        .map_err(|_e| Error::NoResponse)?;

    #[cfg(target_os = "linux")]
    kernel::enable(&socket);

    let mut buf = [0; MAX_PACKET + 1];
    let clocks = Clocks::read();
    let sent = clocks.at;
    socket.send(request).await.map_err(|_e| Error::NoResponse)?;
    let deadline = sent.checked_add(wait.min(MAX_WAIT)).unwrap_or(sent);
    loop {
        let (len, arrival) = timeout_at(deadline, receive(&socket, &mut buf))
            .await
            .map_err(|_e| Error::NoResponse)?
            .map_err(|_e| Error::NoResponse)?;
        let read = Instant::now();
        if read >= deadline {
            return Err(Error::NoResponse);
        }
        if len > MAX_PACKET {
            continue;
        }
        let packet = buf.get(..len).unwrap_or_default();
        let echoes = Header::decode(packet).is_some_and(|(header, _)| {
            header.version == VERSION && header.mode == MODE_SERVER && header.origin == transmit
        });
        let Some(header) = echoes.then(|| accept(packet)).flatten() else {
            continue;
        };
        let wall_nanos = unix_nanos(clocks.wall);
        let elapsed = i128::try_from(read.duration_since(sent).as_nanos()).unwrap_or(i128::MAX);
        // Kernel stamps, relative to the send call: each is used only if it lies where it
        // must, between the send call and the read, which a clock step would break.
        let within = |bound: i128| {
            move |stamp: i128| {
                let since_send = stamp.checked_sub(wall_nanos)?;
                (0..=bound).contains(&since_send).then_some(since_send)
            }
        };
        let t4_rel = arrival.and_then(within(elapsed)).unwrap_or(elapsed);
        #[cfg(target_os = "linux")]
        let t1_rel = kernel::departure(&socket)
            .and_then(within(t4_rel))
            .unwrap_or(0);
        #[cfg(not(target_os = "linux"))]
        let t1_rel = 0;
        let since_send = Duration::from_nanos(u64::try_from(t4_rel).unwrap_or_default());
        return Ok(Exchange {
            header,
            t1: timestamp(wall_nanos.saturating_add(t1_rel)),
            t4: timestamp(wall_nanos.saturating_add(t4_rel)),
            received: clocks.after(since_send),
        });
    }
}

/// Reads one datagram, with the kernel's arrival time where available.
async fn receive(socket: &UdpSocket, buf: &mut [u8]) -> std::io::Result<(usize, Option<i128>)> {
    #[cfg(target_os = "linux")]
    return socket
        .async_io(Interest::READABLE, || kernel::recv(socket, buf))
        .await;
    #[cfg(not(target_os = "linux"))]
    socket.recv(buf).await.map(|len| (len, None))
}
