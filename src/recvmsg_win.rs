use std::io;
use std::mem::{self, MaybeUninit};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::io::AsRawSocket;
use std::sync::OnceLock;

use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_PKTINFO, IN6_PKTINFO, IP_PKTINFO, IPPROTO_IP, IPPROTO_IPV6, IPV6_PKTINFO,
    LPFN_WSARECVMSG, SIO_GET_EXTENSION_FUNCTION_POINTER, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_STORAGE, SOCKET, WSABUF, WSAGetLastError, WSAIoctl, WSAMSG,
};

const SOCKET_ERROR: i32 = -1;

// GUID for WSARecvMsg (WSAID_WSARECVMSG)
const WSAID_WSARECVMSG: windows_sys::core::GUID = windows_sys::core::GUID {
    data1: 0xF689_D7C8,
    data2: 0x6F1F,
    data3: 0x436B,
    data4: [0x8A, 0x53, 0xE5, 0x4F, 0xE3, 0x51, 0xC3, 0x22],
};

static WSARECVMSG: OnceLock<LPFN_WSARECVMSG> = OnceLock::new();

fn get_wsarecvmsg(socket: SOCKET) -> io::Result<LPFN_WSARECVMSG> {
    if let Some(f) = WSARECVMSG.get() {
        return Ok(*f);
    }
    let mut func_ptr: LPFN_WSARECVMSG = None;
    let mut bytes_returned: u32 = 0;
    let ret = unsafe {
        WSAIoctl(
            socket,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            &WSAID_WSARECVMSG as *const _ as *const _,
            mem::size_of_val(&WSAID_WSARECVMSG) as u32,
            &mut func_ptr as *mut _ as *mut _,
            mem::size_of::<LPFN_WSARECVMSG>() as u32,
            &mut bytes_returned,
            std::ptr::null_mut(),
            None,
        )
    };
    if ret == SOCKET_ERROR {
        return Err(io::Error::from_raw_os_error(unsafe {
            WSAGetLastError() as i32
        }));
    }
    // Store whichever thread wins; all will store the same value.
    let _ = WSARECVMSG.set(func_ptr);
    Ok(func_ptr)
}

pub fn enable_pktinfo(socket: &tokio::net::UdpSocket, ipv6: bool) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::setsockopt;
    let raw = socket.as_raw_socket() as SOCKET;
    let val: u32 = 1;
    let ret = if ipv6 {
        unsafe {
            setsockopt(
                raw,
                IPPROTO_IPV6,
                IPV6_PKTINFO,
                &val as *const _ as *const u8,
                mem::size_of_val(&val) as i32,
            )
        }
    } else {
        unsafe {
            setsockopt(
                raw,
                IPPROTO_IP,
                IP_PKTINFO,
                &val as *const _ as *const u8,
                mem::size_of_val(&val) as i32,
            )
        }
    };
    if ret == SOCKET_ERROR {
        Err(io::Error::from_raw_os_error(unsafe {
            WSAGetLastError() as i32
        }))
    } else {
        Ok(())
    }
}

pub fn recvmsg_pktinfo(
    socket: &tokio::net::UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, crate::PktInfo)> {
    let raw = socket.as_raw_socket() as SOCKET;
    let wsarecvmsg =
        get_wsarecvmsg(raw)?.ok_or_else(|| io::Error::other("WSARecvMsg not available"))?;

    // Source address storage.
    let mut src_addr: SOCKADDR_STORAGE = unsafe { mem::zeroed() };

    // WSABUF pointing at user buffer.
    let mut wsabuf = WSABUF {
        len: buf.len() as u32,
        buf: buf.as_mut_ptr(),
    };

    // Control message buffer.
    const CMSG_BUF_SIZE: usize = 512;
    let mut cmsg_buf: [MaybeUninit<u8>; CMSG_BUF_SIZE] =
        unsafe { MaybeUninit::uninit().assume_init() };

    let mut msg = WSAMSG {
        name: &mut src_addr as *mut _ as *mut _,
        namelen: mem::size_of::<SOCKADDR_STORAGE>() as i32,
        lpBuffers: &mut wsabuf,
        dwBufferCount: 1,
        Control: WSABUF {
            len: CMSG_BUF_SIZE as u32,
            buf: cmsg_buf.as_mut_ptr() as *mut u8,
        },
        dwFlags: 0,
    };

    let mut bytes_received: u32 = 0;
    let ret = unsafe {
        wsarecvmsg(
            raw,
            &mut msg,
            &mut bytes_received,
            std::ptr::null_mut(),
            None,
        )
    };
    if ret == SOCKET_ERROR {
        let err = unsafe { WSAGetLastError() };
        // WSAEWOULDBLOCK → WouldBlock so the async loop retries.
        const WSAEWOULDBLOCK: i32 = 10035;
        if err as i32 == WSAEWOULDBLOCK {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        return Err(io::Error::from_raw_os_error(err as i32));
    }

    // Parse source address.
    let addr_src = sockaddr_storage_to_socketaddr(&src_addr, msg.namelen as u32)?;

    // Walk control messages.
    let mut if_index: u32 = 0;
    let mut addr_dst: Option<IpAddr> = None;

    let ctrl_buf = unsafe { std::slice::from_raw_parts(msg.Control.buf, msg.Control.len as usize) };

    parse_cmsgs(ctrl_buf, &mut if_index, &mut addr_dst);

    let addr_dst =
        addr_dst.ok_or_else(|| io::Error::other("no pktinfo control message received"))?;

    Ok((
        bytes_received as usize,
        crate::PktInfo {
            if_index,
            addr_src,
            addr_dst,
        },
    ))
}

/// Minimal CMSG iteration for Windows WSAMSG control messages.
fn parse_cmsgs(buf: &[u8], if_index: &mut u32, addr_dst: &mut Option<IpAddr>) {
    // Windows WSACMSGHDR layout:
    //   cmsg_len : usize   (total length including header and data)
    //   cmsg_level: i32
    //   cmsg_type : i32
    //   data starts at next aligned offset after the header

    #[repr(C)]
    struct WsaCmsgHdr {
        cmsg_len: usize,
        cmsg_level: i32,
        cmsg_type: i32,
    }

    let hdr_size = mem::size_of::<WsaCmsgHdr>();
    // Data starts right after header (Windows aligns to pointer size).
    let data_offset = align_up(hdr_size, mem::size_of::<usize>());

    let mut offset = 0usize;
    while offset + hdr_size <= buf.len() {
        let hdr = unsafe { &*(buf.as_ptr().add(offset) as *const WsaCmsgHdr) };
        let total = hdr.cmsg_len;
        if total < hdr_size || offset + total > buf.len() {
            break;
        }

        let data_start = offset + data_offset;

        if hdr.cmsg_level == IPPROTO_IP && hdr.cmsg_type == IP_PKTINFO {
            if data_start + mem::size_of::<IN_PKTINFO>() <= offset + total {
                let pkt = unsafe { &*(buf.as_ptr().add(data_start) as *const IN_PKTINFO) };
                *if_index = pkt.ipi_ifindex;
                *addr_dst = Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(unsafe {
                    pkt.ipi_addr.S_un.S_addr
                }))));
            }
        } else if hdr.cmsg_level == IPPROTO_IPV6
            && hdr.cmsg_type == IPV6_PKTINFO
            && data_start + mem::size_of::<IN6_PKTINFO>() <= offset + total
        {
            let pkt = unsafe { &*(buf.as_ptr().add(data_start) as *const IN6_PKTINFO) };
            *if_index = pkt.ipi6_ifindex;
            *addr_dst = Some(IpAddr::V6(Ipv6Addr::from(unsafe { pkt.ipi6_addr.u.Byte })));
        }

        // Advance to next header (aligned to pointer size).
        let next = offset + align_up(total, mem::size_of::<usize>());
        if next <= offset {
            break;
        }
        offset = next;
    }
}

fn align_up(val: usize, align: usize) -> usize {
    (val + align - 1) & !(align - 1)
}

fn sockaddr_storage_to_socketaddr(addr: &SOCKADDR_STORAGE, _len: u32) -> io::Result<SocketAddr> {
    match addr.ss_family {
        x if x == AF_INET => {
            let a = unsafe { &*(addr as *const _ as *const SOCKADDR_IN) };
            let ip = Ipv4Addr::from(u32::from_be(unsafe { a.sin_addr.S_un.S_addr }));
            Ok(SocketAddr::new(IpAddr::V4(ip), u16::from_be(a.sin_port)))
        }
        x if x == AF_INET6 => {
            let a = unsafe { &*(addr as *const _ as *const SOCKADDR_IN6) };
            let ip = Ipv6Addr::from(unsafe { a.sin6_addr.u.Byte });
            Ok(SocketAddr::new(IpAddr::V6(ip), u16::from_be(a.sin6_port)))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported address family",
        )),
    }
}
