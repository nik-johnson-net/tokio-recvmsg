# tokio-recvmsg

Async `recvmsg` extension trait for `tokio::net::UdpSocket` that exposes per-packet metadata: receiving interface index, source address, and destination address.

Tokio's `UdpSocket` only provides `recv_from`, which returns the sender's address but discards the ancillary data the OS delivers via `recvmsg(2)` / `WSARecvMsg`. This metadata is essential for:

- **Multicast servers** — determining which interface a packet arrived on so replies are sent back out the same interface
- **Multi-homed servers** — knowing which local IP was targeted so replies use the correct source address

## Usage

```toml
[dependencies]
tokio-recvmsg = { path = "." }
tokio = { version = "1", features = ["net", "rt-multi-thread", "macros"] }
```

```rust
use tokio::net::UdpSocket;
use tokio_recvmsg::UdpSocketRecvMsg;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let socket = UdpSocket::bind("0.0.0.0:9000").await?;

    // Enable IP_PKTINFO / IPV6_RECVPKTINFO (auto-detected from bound address)
    socket.enable_pktinfo()?;

    let mut buf = [0u8; 4096];
    let (n, info) = socket.recv_msg(&mut buf).await?;

    println!("received {} bytes", n);
    println!("  from:      {}", info.addr_src);
    println!("  to (local):{}", info.addr_dst);
    println!("  interface: {}", info.if_index);

    Ok(())
}
```

## API

### `PktInfo`

```rust
pub struct PktInfo {
    /// Interface index the packet arrived on.
    pub if_index: u32,
    /// Source address (IP + port) of the sender.
    pub addr_src: SocketAddr,
    /// Destination IP — the local address the packet was addressed to.
    pub addr_dst: IpAddr,
}
```

### `UdpSocketRecvMsg`

```rust
pub trait UdpSocketRecvMsg {
    fn enable_pktinfo(&self) -> io::Result<()>;
    async fn recv_msg(&self, buf: &mut [u8]) -> io::Result<(usize, PktInfo)>;
}
```

`enable_pktinfo` must be called once after binding. The address family (`IP_PKTINFO` for IPv4, `IPV6_RECVPKTINFO` for IPv6) is detected automatically from the socket's bound local address.

## Platform support

| Platform | Mechanism |
|----------|-----------|
| Linux / macOS / other Unix | `recvmsg(2)` + `IP_PKTINFO` / `IPV6_RECVPKTINFO` via `libc` |
| Windows | `WSARecvMsg` (loaded at runtime) + `IP_PKTINFO` / `IPV6_PKTINFO` via `windows-sys` |

## Dependencies

- [`tokio`](https://docs.rs/tokio) — async runtime and `UdpSocket`
- [`socket2`](https://docs.rs/socket2) — portable socket helpers
- [`libc`](https://docs.rs/libc) — Unix syscall bindings *(Unix only)*
- [`windows-sys`](https://docs.rs/windows-sys) — Windows API bindings *(Windows only)*

## License

MIT
