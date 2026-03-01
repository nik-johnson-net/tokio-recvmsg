use std::io;
use std::mem::{self, MaybeUninit};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::io::AsRawFd;

use crate::PktInfo;

pub fn enable_pktinfo(socket: &tokio::net::UdpSocket, ipv6: bool) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    let val: libc::c_int = 1;
    let ret = if ipv6 {
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_RECVPKTINFO,
                &val as *const _ as *const libc::c_void,
                mem::size_of_val(&val) as libc::socklen_t,
            )
        }
    } else {
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_PKTINFO,
                &val as *const _ as *const libc::c_void,
                mem::size_of_val(&val) as libc::socklen_t,
            )
        }
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn recvmsg_pktinfo(
    socket: &tokio::net::UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, PktInfo)> {
    let fd = socket.as_raw_fd();

    // Storage for the source address.
    let mut src_addr: libc::sockaddr_storage = unsafe { mem::zeroed() };
    let mut src_addr_len = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;

    // iovec pointing at user buffer.
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };

    // Control message buffer — large enough for in_pktinfo or in6_pktinfo.
    const CMSG_BUF_SIZE: usize = 256;
    let mut cmsg_buf: [MaybeUninit<u8>; CMSG_BUF_SIZE] =
        unsafe { MaybeUninit::uninit().assume_init() };

    let mut msghdr: libc::msghdr = unsafe { mem::zeroed() };
    msghdr.msg_name = &mut src_addr as *mut _ as *mut libc::c_void;
    msghdr.msg_namelen = src_addr_len;
    msghdr.msg_iov = &mut iov;
    msghdr.msg_iovlen = 1;
    msghdr.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msghdr.msg_controllen = CMSG_BUF_SIZE as _;

    let n = unsafe { libc::recvmsg(fd, &mut msghdr, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    src_addr_len = msghdr.msg_namelen;

    // Parse source address.
    let addr_src = sockaddr_to_socketaddr(&src_addr, src_addr_len)?;

    // Walk control messages to find pktinfo.
    let mut if_index: u32 = 0;
    let mut addr_dst: Option<IpAddr> = None;

    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msghdr) };
    while !cmsg.is_null() {
        let level = unsafe { (*cmsg).cmsg_level };
        let typ = unsafe { (*cmsg).cmsg_type };

        if level == libc::IPPROTO_IP && typ == libc::IP_PKTINFO {
            let pktinfo = unsafe {
                let data = libc::CMSG_DATA(cmsg);
                &*(data as *const libc::in_pktinfo)
            };
            if_index = pktinfo.ipi_ifindex as u32;
            addr_dst = Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                pktinfo.ipi_addr.s_addr,
            ))));
        } else if level == libc::IPPROTO_IPV6 && typ == libc::IPV6_PKTINFO {
            let pktinfo = unsafe {
                let data = libc::CMSG_DATA(cmsg);
                &*(data as *const libc::in6_pktinfo)
            };
            if_index = pktinfo.ipi6_ifindex as u32;
            addr_dst = Some(IpAddr::V6(Ipv6Addr::from(pktinfo.ipi6_addr.s6_addr)));
        }

        cmsg = unsafe { libc::CMSG_NXTHDR(&msghdr, cmsg) };
    }

    let addr_dst = addr_dst.ok_or_else(|| {
        io::Error::new(io::ErrorKind::Other, "no pktinfo control message received")
    })?;

    Ok((
        n as usize,
        PktInfo {
            if_index,
            addr_src,
            addr_dst,
        },
    ))
}

fn sockaddr_to_socketaddr(
    addr: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> io::Result<SocketAddr> {
    match addr.ss_family as libc::c_int {
        libc::AF_INET if len >= mem::size_of::<libc::sockaddr_in>() as _ => {
            let a = unsafe { &*(addr as *const _ as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr));
            Ok(SocketAddr::new(IpAddr::V4(ip), u16::from_be(a.sin_port)))
        }
        libc::AF_INET6 if len >= mem::size_of::<libc::sockaddr_in6>() as _ => {
            let a = unsafe { &*(addr as *const _ as *const libc::sockaddr_in6) };
            let ip = Ipv6Addr::from(a.sin6_addr.s6_addr);
            Ok(SocketAddr::new(IpAddr::V6(ip), u16::from_be(a.sin6_port)))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported address family",
        )),
    }
}
