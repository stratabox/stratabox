//! Pure-Rust `AF_NETLINK` / `NETLINK_ROUTE` client for zero-subprocess `veth` creation,
//! namespace placement, interface bring-up, IPv4 CIDR assignment, default routing, and deletion.

mod messages;
#[cfg(test)]
mod tests;

pub use self::messages::*;

use std::ffi::CString;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use stratabox_proto::error::{ApiError, ApiResult};

/// Pure-Rust `AF_NETLINK` / `NETLINK_ROUTE` socket client bound to a specific network namespace.
pub struct NetlinkRouteClient {
    fd: OwnedFd,
    next_seq: u32,
}

impl NetlinkRouteClient {
    /// Open and bind a `NETLINK_ROUTE` raw socket in the calling thread's current network namespace.
    pub fn open() -> ApiResult<Self> {
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if raw_fd < 0 {
            return Err(ApiError::internal(format!(
                "socket(AF_NETLINK, NETLINK_ROUTE) failed: {}",
                io::Error::last_os_error()
            )));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let tv = libc::timeval {
            tv_sec: 5,
            tv_usec: 0,
        };
        unsafe {
            let _ = libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast::<libc::c_void>(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        if unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        } != 0
        {
            return Err(ApiError::internal(format!(
                "bind(AF_NETLINK) failed: {}",
                io::Error::last_os_error()
            )));
        }

        Ok(Self { fd, next_seq: 1 })
    }

    /// Open a `NETLINK_ROUTE` socket bound to `target_netns_fd` while restoring the caller thread's netns.
    pub fn open_in_netns_fd(target_netns_fd: BorrowedFd<'_>) -> ApiResult<Self> {
        let orig_fd = open_current_thread_netns_fd()?;

        struct RestoreNetnsGuard(i32);
        impl Drop for RestoreNetnsGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = libc::setns(self.0, libc::CLONE_NEWNET);
                }
            }
        }

        if unsafe { libc::setns(target_netns_fd.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            let first_err = io::Error::last_os_error();
            let dup_raw =
                unsafe { libc::fcntl(target_netns_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
            if dup_raw < 0 {
                return Err(ApiError::internal(format!(
                    "setns(CLONE_NEWNET) failed: {first_err}"
                )));
            }
            let dup_fd = unsafe { OwnedFd::from_raw_fd(dup_raw) };
            return std::thread::Builder::new()
                .name("stratabox-nlns".into())
                .spawn(move || -> ApiResult<Self> {
                    unsafe {
                        let _ = libc::unshare(libc::CLONE_FS);
                    }
                    if unsafe { libc::setns(dup_fd.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                        return Err(ApiError::internal(format!(
                            "setns(CLONE_NEWNET) in helper thread failed: {}",
                            io::Error::last_os_error()
                        )));
                    }
                    Self::open()
                })
                .map_err(|e| ApiError::internal(format!("failed spawning netlink ns helper: {e}")))?
                .join()
                .map_err(|_| ApiError::internal("netlink ns helper thread panicked"))?;
        }

        let _restore = RestoreNetnsGuard(orig_fd.as_raw_fd());
        Self::open()
    }

    pub fn open_for_pid(sandbox_pid: u32) -> ApiResult<(OwnedFd, Self)> {
        let netns_fd = open_pid_netns_fd(sandbox_pid)?;
        let client = Self::open_in_netns_fd(netns_fd.as_fd())?;
        Ok((netns_fd, client))
    }

    fn alloc_seq(&mut self) -> u32 {
        let s = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        s
    }

    fn send_packet(&self, pkt: &[u8], op_desc: &str) -> ApiResult<()> {
        let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        loop {
            let sent = unsafe {
                libc::sendto(
                    self.fd.as_raw_fd(),
                    pkt.as_ptr().cast::<libc::c_void>(),
                    pkt.len(),
                    0,
                    (&dst as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if sent >= 0 {
                if (sent as usize) != pkt.len() {
                    return Err(ApiError::internal(format!(
                        "short netlink send on {op_desc}: {sent}/{}",
                        pkt.len()
                    )));
                }
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(ApiError::internal(format!(
                "netlink sendto({op_desc}) failed: {err}"
            )));
        }
    }

    fn request_ack(&mut self, pkt: &[u8], seq: u32, op_desc: &str) -> Result<(), i32> {
        if self.send_packet(pkt, op_desc).is_err() {
            return Err(libc::EIO);
        }
        let mut buf = [0u8; 8192];
        loop {
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    0,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err.raw_os_error().unwrap_or(libc::EIO));
            }
            if n == 0 {
                return Err(libc::EPIPE);
            }
            if let Some(()) = decode_nlmsg_ack(&buf[..n as usize], seq)? {
                return Ok(());
            }
        }
    }

    pub fn create_veth_pair(
        &mut self,
        host_ifname: &str,
        peer_ifname: &str,
        peer_netns: PeerNetnsTarget,
    ) -> ApiResult<()> {
        let seq = self.alloc_seq();
        let pkt = encode_rtm_newlink_veth(seq, host_ifname, peer_ifname, peer_netns)?;
        self.request_ack(&pkt, seq, "RTM_NEWLINK(veth)")
            .map_err(|eno| {
                ApiError::internal(format!(
                    "netlink RTM_NEWLINK(veth {host_ifname}<->{peer_ifname}) failed: {}",
                    io::Error::from_raw_os_error(eno)
                ))
            })
    }

    pub fn get_link_index(&mut self, ifname: &str) -> ApiResult<i32> {
        let seq = self.alloc_seq();
        let pkt = encode_rtm_getlink(seq, ifname)?;
        self.send_packet(&pkt, "RTM_GETLINK")?;
        let mut buf = [0u8; 8192];
        loop {
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    0,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(ApiError::internal(format!(
                    "netlink recv(RTM_GETLINK {ifname}) failed: {err}"
                )));
            }
            if n == 0 {
                return Err(ApiError::internal(format!(
                    "unexpected EOF on RTM_GETLINK {ifname}"
                )));
            }
            match decode_rtm_getlink_ifindex(&buf[..n as usize], seq) {
                Ok(Some(idx)) => return Ok(idx),
                Ok(None) => continue,
                Err(eno) => {
                    return Err(ApiError::internal(format!(
                        "netlink RTM_GETLINK({ifname}) failed: {}",
                        io::Error::from_raw_os_error(eno)
                    )));
                }
            }
        }
    }

    pub fn set_link_up(&mut self, ifname: &str) -> ApiResult<i32> {
        let ifindex = self.get_link_index(ifname)?;
        let seq = self.alloc_seq();
        let pkt = encode_rtm_setlink_up(seq, ifindex);
        self.request_ack(&pkt, seq, "RTM_NEWLINK(IFF_UP)")
            .map_err(|eno| {
                ApiError::internal(format!(
                    "netlink RTM_NEWLINK(IFF_UP {ifname} idx={ifindex}) failed: {}",
                    io::Error::from_raw_os_error(eno)
                ))
            })?;
        Ok(ifindex)
    }

    pub fn add_ipv4_addr(
        &mut self,
        ifindex: u32,
        addr: Ipv4Addr,
        prefix_len: u8,
    ) -> ApiResult<()> {
        let seq = self.alloc_seq();
        let pkt = encode_rtm_newaddr_ipv4(seq, ifindex, addr, prefix_len)?;
        match self.request_ack(&pkt, seq, "RTM_NEWADDR") {
            Ok(()) | Err(libc::EEXIST) => Ok(()),
            Err(eno) => Err(ApiError::internal(format!(
                "netlink RTM_NEWADDR({addr}/{prefix_len} on ifindex {ifindex}) failed: {}",
                io::Error::from_raw_os_error(eno)
            ))),
        }
    }

    pub fn add_default_ipv4_route(
        &mut self,
        gateway: Ipv4Addr,
        oif_index: Option<u32>,
    ) -> ApiResult<()> {
        let seq = self.alloc_seq();
        let pkt = encode_rtm_newroute_default_ipv4(seq, gateway, oif_index);
        self.request_ack(&pkt, seq, "RTM_NEWROUTE(default)")
            .map_err(|eno| {
                ApiError::internal(format!(
                    "netlink RTM_NEWROUTE(default via {gateway}) failed: {}",
                    io::Error::from_raw_os_error(eno)
                ))
            })
    }

    pub fn delete_link(&mut self, ifname: &str) -> ApiResult<()> {
        let seq = self.alloc_seq();
        let pkt = encode_rtm_dellink(seq, ifname)?;
        match self.request_ack(&pkt, seq, "RTM_DELLINK") {
            Ok(()) | Err(libc::ENODEV) => Ok(()),
            Err(eno) => Err(ApiError::internal(format!(
                "netlink RTM_DELLINK({ifname}) failed: {}",
                io::Error::from_raw_os_error(eno)
            ))),
        }
    }
}

pub(crate) fn open_pid_netns_fd(sandbox_pid: u32) -> ApiResult<OwnedFd> {
    let path = CString::new(format!("/proc/{sandbox_pid}/ns/net")).unwrap();
    let raw_fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if raw_fd < 0 {
        return Err(ApiError::internal(format!(
            "failed opening /proc/{sandbox_pid}/ns/net: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

fn open_current_thread_netns_fd() -> ApiResult<OwnedFd> {
    let raw_fd =
        unsafe { libc::open(c"/proc/thread-self/ns/net".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if raw_fd >= 0 {
        return Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) });
    }
    let fallback_fd =
        unsafe { libc::open(c"/proc/self/ns/net".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fallback_fd < 0 {
        return Err(ApiError::internal(format!(
            "failed opening /proc/thread-self/ns/net: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fallback_fd) })
}
