//! Kernel timestamps (`SO_TIMESTAMPING`, software): when the request left the network
//! stack and when the response entered it, free of the scheduling delays around the
//! send and receive calls.

use std::io;
use std::io::IoSliceMut;
#[cfg(feature = "server")]
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd as _};

use nix::cmsg_space;
#[cfg(feature = "server")]
use nix::sys::socket::SockaddrStorage;
use nix::sys::socket::sockopt::ReceiveTimestampns;
use nix::sys::socket::{
    ControlMessageOwned, MsgFlags, SockaddrLike, Timestamps, recvmsg, setsockopt,
};
#[cfg(feature = "client")]
use nix::sys::socket::{TimestampingFlag, sockopt::Timestamping};
use nix::sys::time::TimeSpec;
use tokio::net::UdpSocket;

/// Asks the kernel to timestamp departures and arrivals; arrivals only on kernels
/// without `SO_TIMESTAMPING`.
///
/// Arrival stamps depend on a system-wide switch that the first such socket turns on,
/// deferred to a kernel work queue: a packet that arrives before it takes effect goes
/// unstamped. A socket that stays enabled keeps the switch on; see [`keep_enabled`].
#[cfg(feature = "client")]
pub(crate) fn enable(socket: &impl AsFd) {
    let flags = TimestampingFlag::SOF_TIMESTAMPING_SOFTWARE
        | TimestampingFlag::SOF_TIMESTAMPING_RX_SOFTWARE
        | TimestampingFlag::SOF_TIMESTAMPING_TX_SOFTWARE
        | TimestampingFlag::SOF_TIMESTAMPING_OPT_TSONLY;
    if setsockopt(socket, Timestamping, &flags).is_err() {
        let _arrivals_only = setsockopt(socket, ReceiveTimestampns, &true);
    }
}

/// Asks the kernel to timestamp arrivals only.
#[cfg(feature = "server")]
pub(crate) fn enable_arrivals(socket: &impl AsFd) {
    let _userspace_otherwise = setsockopt(socket, ReceiveTimestampns, &true);
}

/// An idle socket that holds kernel timestamping on for as long as it lives, so the
/// short-lived exchange sockets find it already enabled.
#[cfg(feature = "client")]
pub(crate) fn keep_enabled() -> Option<std::net::UdpSocket> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").ok()?;
    enable(&socket);
    Some(socket)
}

/// Reads one datagram without blocking, with its arrival time in Unix nanoseconds if the
/// kernel attached one.
#[cfg(feature = "client")]
pub(crate) fn recv(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, Option<i128>)> {
    let (len, _, stamp) = read::<()>(socket, buf, MsgFlags::MSG_DONTWAIT)?;
    Ok((len, stamp))
}

/// As [`recv`], with the sender's address.
#[cfg(feature = "server")]
pub(crate) fn recv_from(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<i128>)> {
    let (len, from, stamp) = read::<SockaddrStorage>(socket, buf, MsgFlags::MSG_DONTWAIT)?;
    let v4 = |from: &SockaddrStorage| Some(SocketAddr::V4((*from.as_sockaddr_in()?).into()));
    let v6 = |from: &SockaddrStorage| Some(SocketAddr::V6((*from.as_sockaddr_in6()?).into()));
    let from = from.and_then(|from| v4(&from).or_else(|| v6(&from)));
    Ok((len, from.ok_or(io::ErrorKind::InvalidData)?, stamp))
}

/// When the socket's one request left the stack, from its error queue. By the time a
/// response has arrived, the departure stamp has been queued.
#[cfg(feature = "client")]
pub(crate) fn departure(socket: &UdpSocket) -> Option<i128> {
    let flags = MsgFlags::MSG_ERRQUEUE | MsgFlags::MSG_DONTWAIT;
    read::<()>(socket, &mut [0; 64], flags).ok()?.2
}

fn read<S: SockaddrLike>(
    socket: &UdpSocket,
    buf: &mut [u8],
    flags: MsgFlags,
) -> io::Result<(usize, Option<S>, Option<i128>)> {
    // Room for the timestamps and the error queue's `sock_extended_err` with its address.
    let mut control = cmsg_space!(Timestamps, [u64; 8]);
    let mut iov = [IoSliceMut::new(buf)];
    let message = recvmsg::<S>(socket.as_raw_fd(), &mut iov, Some(&mut control), flags)?;
    let stamp = message.cmsgs().ok().and_then(|mut cmsgs| {
        cmsgs.find_map(|cmsg| match cmsg {
            ControlMessageOwned::ScmTimestampsns(stamps) => Some(nanos(stamps.system)),
            ControlMessageOwned::ScmTimestampns(stamp) => Some(nanos(stamp)),
            _ => None,
        })
    });
    let stamp = stamp.filter(|&nanos| nanos != 0);
    Ok((message.bytes, message.address, stamp))
}

fn nanos(time: TimeSpec) -> i128 {
    i128::from(time.tv_sec())
        .saturating_mul(1_000_000_000)
        .saturating_add(i128::from(time.tv_nsec()))
}

#[cfg(all(test, feature = "client"))]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::time::SystemTime;

    use tokio::net::UdpSocket;

    use super::{departure, enable, keep_enabled, recv};
    use crate::time::unix_nanos;

    #[tokio::test]
    async fn stamps_departure_and_arrival() {
        let _keeper = keep_enabled().unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(peer.local_addr().unwrap()).await.unwrap();
        peer.connect(socket.local_addr().unwrap()).await.unwrap();
        enable(&socket);

        let before = unix_nanos(SystemTime::now());
        let payload: [u8; 48] = rand::random();
        socket.send(&payload).await.unwrap();
        let mut echo = [0; 48];
        let len = peer.recv(&mut echo).await.unwrap();
        peer.send(echo.get(..len).unwrap()).await.unwrap();

        socket.readable().await.unwrap();
        let mut buf = [0; 64];
        let (len, arrival) = recv(&socket, &mut buf).unwrap();
        let after = unix_nanos(SystemTime::now());
        assert_eq!(buf.get(..len), Some(&payload[..]));
        let (sent, arrived) = (departure(&socket).unwrap(), arrival.unwrap());
        assert!(before <= sent && sent <= arrived && arrived <= after);
    }
}
