//! In-guest network (`eth0` IPv4 CIDR + default gateway via `AF_NETLINK`) and `/etc/resolv.conf`
//! rebinding for cloned/forked MicroVMs.

use std::ffi::CStr;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use stratabox_proto::{ApiError, ApiResult};

const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_CREATE: u16 = 0x0400;

const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_NEWROUTE: u16 = 24;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

const RTN_UNICAST: u8 = 1;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_TABLE_MAIN: u8 = 254;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;

pub(super) fn apply_sandbox_rebind(
    guest_ipv4_cidr: Option<&str>,
    gateway_ipv4: Option<&str>,
    resolv_conf: Option<&str>,
) -> ApiResult<()> {
    if let Some(rc_body) = resolv_conf {
        let _ = std::fs::write("/etc/resolv.conf", rc_body);
    }

    if let Some(cidr_raw) = guest_ipv4_cidr.map(str::trim).filter(|s| !s.is_empty()) {
        let (guest_ip, prefix) = parse_ipv4_cidr(cidr_raw)?;
        let gw_ip = match gateway_ipv4.map(str::trim).filter(|s| !s.is_empty()) {
            Some(gw_raw) => Some(gw_raw.parse::<Ipv4Addr>().map_err(|e| {
                ApiError::invalid_argument(format!("invalid gateway_ipv4 '{gw_raw}': {e}"))
            })?),
            None => None,
        };
        rebind_eth0_ipv4(guest_ip, prefix, gw_ip)?;
    }

    Ok(())
}

pub(super) fn parse_ipv4_cidr(raw: &str) -> ApiResult<(Ipv4Addr, u8)> {
    if let Some((ip_part, pfx_part)) = raw.split_once('/') {
        let ip = ip_part.trim().parse::<Ipv4Addr>().map_err(|e| {
            ApiError::invalid_argument(format!("invalid guest IPv4 '{ip_part}': {e}"))
        })?;
        let prefix = pfx_part.trim().parse::<u8>().map_err(|e| {
            ApiError::invalid_argument(format!("invalid IPv4 prefix '{pfx_part}': {e}"))
        })?;
        if prefix > 32 {
            return Err(ApiError::invalid_argument(format!(
                "IPv4 prefix {prefix} out of range 0..=32"
            )));
        }
        Ok((ip, prefix))
    } else {
        let ip = raw.parse::<Ipv4Addr>().map_err(|e| {
            ApiError::invalid_argument(format!("invalid guest IPv4 '{raw}': {e}"))
        })?;
        Ok((ip, 30))
    }
}

fn rebind_eth0_ipv4(guest_ip: Ipv4Addr, prefix: u8, gateway_ip: Option<Ipv4Addr>) -> ApiResult<()> {
    // SAFETY: `c"eth0"` is a NUL-terminated static C string.
    let ifindex = unsafe { libc::if_nametoindex(c"eth0".as_ptr()) };
    if ifindex == 0 {
        return Ok(());
    }

    let nl_fd = open_netlink_route_socket()
        .map_err(|e| ApiError::internal(format!("failed opening NETLINK_ROUTE socket: {e}")))?;

    for (old_ip, old_prefix) in list_existing_eth0_ipv4() {
        if old_ip != guest_ip || old_prefix != prefix {
            let msg = build_ifaddr_msg(
                RTM_DELADDR,
                NLM_F_REQUEST | NLM_F_ACK,
                1,
                ifindex,
                old_ip,
                old_prefix,
            );
            let _ = send_netlink_checked(&nl_fd, &msg);
        }
    }

    let add_addr = build_ifaddr_msg(
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        2,
        ifindex,
        guest_ip,
        prefix,
    );
    if let Err(e) = send_netlink_checked(&nl_fd, &add_addr) {
        if e.raw_os_error() != Some(libc::EEXIST) {
            return Err(ApiError::internal(format!(
                "failed assigning {guest_ip}/{prefix} to eth0: {e}"
            )));
        }
    }

    let set_up = build_ifinfo_up_msg(3, ifindex as i32);
    let _ = send_netlink_checked(&nl_fd, &set_up);

    if let Some(gw) = gateway_ip {
        let set_route = build_default_route_msg(4, ifindex, gw);
        if let Err(e) = send_netlink_checked(&nl_fd, &set_route) {
            return Err(ApiError::internal(format!(
                "failed updating default route via {gw} on eth0: {e}"
            )));
        }
    }

    Ok(())
}

fn open_netlink_route_socket() -> io::Result<OwnedFd> {
    // SAFETY: creates an `AF_NETLINK` raw socket with `SOCK_CLOEXEC`.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly created valid file descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn list_existing_eth0_ipv4() -> Vec<(Ipv4Addr, u8)> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` initializes `head` on return `0`; freed via `freeifaddrs` below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return out;
    }
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` points to a valid linked-list node allocated by `getifaddrs`.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            let name = unsafe { CStr::from_ptr(ifa.ifa_name) };
            let fam = unsafe { (*ifa.ifa_addr).sa_family } as i32;
            if name.to_bytes() == b"eth0" && fam == libc::AF_INET {
                let sin: &libc::sockaddr_in = unsafe { &*ifa.ifa_addr.cast() };
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                let prefix = if !ifa.ifa_netmask.is_null() {
                    let mask_sin: &libc::sockaddr_in = unsafe { &*ifa.ifa_netmask.cast() };
                    u32::from_be(mask_sin.sin_addr.s_addr).count_ones() as u8
                } else {
                    30
                };
                out.push((ip, prefix));
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe {
        libc::freeifaddrs(head);
    }
    out
}

fn push_rta(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let rta_len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&rta_len.to_ne_bytes());
    buf.extend_from_slice(&rta_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let aligned = (buf.len() + 3) & !3;
    buf.resize(aligned, 0);
}

fn finish_nlmsg(nlmsg_type: u16, nlmsg_flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let total_len = (16 + body.len()) as u32;
    let mut msg = Vec::with_capacity(total_len as usize);
    msg.extend_from_slice(&total_len.to_ne_bytes());
    msg.extend_from_slice(&nlmsg_type.to_ne_bytes());
    msg.extend_from_slice(&nlmsg_flags.to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(body);
    msg
}

fn build_ifaddr_msg(
    nlmsg_type: u16,
    flags: u16,
    seq: u32,
    ifindex: u32,
    ip: Ipv4Addr,
    prefix: u8,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(32);
    body.push(libc::AF_INET as u8);
    body.push(prefix);
    body.push(0);
    body.push(RT_SCOPE_UNIVERSE);
    body.extend_from_slice(&ifindex.to_ne_bytes());
    let octets = ip.octets();
    push_rta(&mut body, IFA_LOCAL, &octets);
    push_rta(&mut body, IFA_ADDRESS, &octets);
    finish_nlmsg(nlmsg_type, flags, seq, &body)
}

fn build_ifinfo_up_msg(seq: u32, ifindex: i32) -> Vec<u8> {
    let mut body = Vec::with_capacity(16);
    body.push(libc::AF_UNSPEC as u8);
    body.push(0);
    body.extend_from_slice(&0u16.to_ne_bytes());
    body.extend_from_slice(&ifindex.to_ne_bytes());
    let up = libc::IFF_UP as u32;
    body.extend_from_slice(&up.to_ne_bytes());
    body.extend_from_slice(&up.to_ne_bytes());
    finish_nlmsg(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq, &body)
}

fn build_default_route_msg(seq: u32, ifindex: u32, gw: Ipv4Addr) -> Vec<u8> {
    let mut body = Vec::with_capacity(36);
    body.push(libc::AF_INET as u8);
    body.push(0); // rtm_dst_len = 0 (default route)
    body.push(0); // rtm_src_len
    body.push(0); // rtm_tos
    body.push(RT_TABLE_MAIN);
    body.push(RTPROT_BOOT);
    body.push(RT_SCOPE_UNIVERSE);
    body.push(RTN_UNICAST);
    body.extend_from_slice(&0u32.to_ne_bytes());
    push_rta(&mut body, RTA_GATEWAY, &gw.octets());
    push_rta(&mut body, RTA_OIF, &ifindex.to_ne_bytes());
    finish_nlmsg(
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
        &body,
    )
}

fn send_netlink_checked(fd: &OwnedFd, msg: &[u8]) -> io::Result<()> {
    let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            msg.as_ptr().cast(),
            msg.len(),
            0,
            (&dst as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut reply = [0u8; 1024];
    loop {
        let n = unsafe { libc::recv(fd.as_raw_fd(), reply.as_mut_ptr().cast(), reply.len(), 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        let n = n as usize;
        if n < 16 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short netlink reply",
            ));
        }
        let nlmsg_type = u16::from_ne_bytes([reply[4], reply[5]]);
        if nlmsg_type == NLMSG_NOOP {
            continue;
        }
        if nlmsg_type == NLMSG_ERROR {
            if n < 20 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated NLMSG_ERROR",
                ));
            }
            let code = i32::from_ne_bytes([reply[16], reply[17], reply[18], reply[19]]);
            if code == 0 {
                return Ok(());
            }
            return Err(io::Error::from_raw_os_error(-code));
        }
        return Ok(());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ipv4_cidr_handles_explicit_and_default_prefix() {
        assert_eq!(
            parse_ipv4_cidr("10.233.4.2/30").unwrap(),
            (Ipv4Addr::new(10, 233, 4, 2), 30)
        );
        assert_eq!(
            parse_ipv4_cidr("10.233.4.6").unwrap(),
            (Ipv4Addr::new(10, 233, 4, 6), 30)
        );
        assert!(parse_ipv4_cidr("10.233.4.2/33").is_err());
    }
}
