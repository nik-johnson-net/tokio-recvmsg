use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tokio::net::UdpSocket;
use tokio_recvmsg::UdpSocketRecvMsg;

#[tokio::test]
async fn test_ipv4_pktinfo() {
    let recv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    recv.enable_pktinfo().unwrap();
    let recv_addr = recv.local_addr().unwrap();

    let send = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    send.send_to(b"hello", recv_addr).await.unwrap();

    let mut buf = [0u8; 64];
    let (n, info) = recv.recv_msg(&mut buf).await.unwrap();

    assert_eq!(&buf[..n], b"hello");
    assert_eq!(info.addr_dst, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert!(info.if_index > 0, "if_index should be non-zero");
    assert_eq!(info.addr_src.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
}

#[tokio::test]
async fn test_ipv6_pktinfo() {
    let recv = match UdpSocket::bind("[::1]:0").await {
        Ok(s) => s,
        Err(_) => {
            eprintln!("IPv6 loopback not available, skipping test");
            return;
        }
    };
    recv.enable_pktinfo().unwrap();
    let recv_addr = recv.local_addr().unwrap();

    let send = UdpSocket::bind("[::1]:0").await.unwrap();
    send.send_to(b"world", recv_addr).await.unwrap();

    let mut buf = [0u8; 64];
    let (n, info) = recv.recv_msg(&mut buf).await.unwrap();

    assert_eq!(&buf[..n], b"world");
    assert_eq!(info.addr_dst, IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert!(info.if_index > 0, "if_index should be non-zero");
    assert_eq!(info.addr_src.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
}
