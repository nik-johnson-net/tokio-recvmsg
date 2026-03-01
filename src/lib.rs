use std::io;
use std::net::{IpAddr, SocketAddr};

#[cfg(unix)]
mod recvmsg_unix;
#[cfg(unix)]
use recvmsg_unix as sys;

#[cfg(windows)]
mod recvmsg_win;
#[cfg(windows)]
use recvmsg_win as sys;

/// Packet metadata returned by [`UdpSocketRecvMsg::recv_msg`].
pub struct PktInfo {
    /// Interface index on which the packet was received.
    pub if_index: u32,
    /// Source address (IP + port) of the sender.
    pub addr_src: SocketAddr,
    /// Destination IP address (the local address the packet was sent to).
    pub addr_dst: IpAddr,
}

/// Extension trait adding `recvmsg`-style packet-info support to [`tokio::net::UdpSocket`].
pub trait UdpSocketRecvMsg {
    /// Enable `IP_PKTINFO` (IPv4) or `IPV6_RECVPKTINFO` (IPv6) on the socket.
    ///
    /// The address family is detected automatically from the socket's bound address.
    /// Must be called before [`recv_msg`](Self::recv_msg).
    fn enable_pktinfo(&self) -> io::Result<()>;

    /// Receive a datagram and return `(bytes_received, PktInfo)`.
    fn recv_msg(
        &self,
        buf: &mut [u8],
    ) -> impl std::future::Future<Output = io::Result<(usize, PktInfo)>> + Send;
}

impl UdpSocketRecvMsg for tokio::net::UdpSocket {
    fn enable_pktinfo(&self) -> io::Result<()> {
        let ipv6 = self.local_addr()?.is_ipv6();
        sys::enable_pktinfo(self, ipv6)
    }

    async fn recv_msg(&self, buf: &mut [u8]) -> io::Result<(usize, PktInfo)> {
        loop {
            self.readable().await?;
            match self.try_io(tokio::io::Interest::READABLE, || {
                sys::recvmsg_pktinfo(self, buf)
            }) {
                Ok(result) => return Ok(result),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }
}
