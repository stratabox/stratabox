//! Binary `NETLINK_ROUTE` wire structs, encoders (`RTM_NEWLINK`/`RTM_GETLINK`/`RTM_NEWADDR`/`RTM_NEWROUTE`),
//! and `NLMSG_ACK` / `ifi_index` response decoders.

use crate::network::policy::ipv4_prefix_mask;
use std::net::Ipv4Addr;
use stratabox_proto::error::{ApiError, ApiResult};

pub const NLMSG_ALIGNTO: usize = 4;
pub const NLMSG_HDRLEN: usize = 16;
pub const NLMSG_ERROR: u16 = 0x02;

pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_ACK: u16 = 0x0004;
pub const NLM_F_REPLACE: u16 = 0x0100;
pub const NLM_F_EXCL: u16 = 0x0200;
pub const NLM_F_CREATE: u16 = 0x0400;

pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_NEWROUTE: u16 = 24;

pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_LINKINFO: u16 = 18;
pub const IFLA_NET_NS_PID: u16 = 19;
pub const IFLA_NET_NS_FD: u16 = 28;

pub const IFLA_INFO_KIND: u16 = 1;
pub const IFLA_INFO_DATA: u16 = 2;
pub const VETH_INFO_PEER: u16 = 1;

pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;
pub const IFA_BROADCAST: u16 = 4;
pub const IFA_F_PERMANENT: u8 = 0x80;

pub const RT_SCOPE_UNIVERSE: u8 = 0;
pub const RT_TABLE_MAIN: u8 = 254;
pub const RTPROT_BOOT: u8 = 3;
pub const RTN_UNICAST: u8 = 1;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;

/// Target network namespace selector for `VETH_INFO_PEER` creation or `RTM_NEWLINK` movement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerNetnsTarget {
    NetnsFd(i32),
    NetnsPid(u32),
}

/// Wire header `struct nlmsghdr` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NlMsgHdr {
    pub nlmsg_len: u32,
    pub nlmsg_type: u16,
    pub nlmsg_flags: u16,
    pub nlmsg_seq: u32,
    pub nlmsg_pid: u32,
}

/// Wire body `struct ifinfomsg` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IfInfoMsg {
    pub ifi_family: u8,
    pub ifi_pad: u8,
    pub ifi_type: u16,
    pub ifi_index: i32,
    pub ifi_flags: u32,
    pub ifi_change: u32,
}

/// Wire body `struct ifaddrmsg` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IfAddrMsg {
    pub ifa_family: u8,
    pub ifa_prefixlen: u8,
    pub ifa_flags: u8,
    pub ifa_scope: u8,
    pub ifa_index: u32,
}

/// Wire body `struct rtmsg` (12 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RtMsg {
    pub rtm_family: u8,
    pub rtm_dst_len: u8,
    pub rtm_src_len: u8,
    pub rtm_tos: u8,
    pub rtm_table: u8,
    pub rtm_protocol: u8,
    pub rtm_scope: u8,
    pub rtm_type: u8,
    pub rtm_flags: u32,
}

#[inline]
pub const fn nlmsg_align(len: usize) -> usize {
    (len + NLMSG_ALIGNTO - 1) & !(NLMSG_ALIGNTO - 1)
}

fn validate_ifname(ifname: &str) -> ApiResult<()> {
    if ifname.is_empty() || ifname.len() >= libc::IFNAMSIZ || ifname.as_bytes().contains(&0) {
        return Err(ApiError::invalid_argument(format!(
            "invalid network interface name '{ifname}'"
        )));
    }
    Ok(())
}

pub(super) fn push_struct<T: Copy>(buf: &mut Vec<u8>, val: &T) {
    let bytes = unsafe {
        std::slice::from_raw_parts((val as *const T).cast::<u8>(), std::mem::size_of::<T>())
    };
    buf.extend_from_slice(bytes);
}

fn push_rtattr(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let unpadded_len = 4 + payload.len();
    let aligned_len = nlmsg_align(unpadded_len);
    buf.extend_from_slice(&(unpadded_len as u16).to_ne_bytes());
    buf.extend_from_slice(&rta_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    if aligned_len > unpadded_len {
        buf.resize(buf.len() + (aligned_len - unpadded_len), 0);
    }
}

fn push_rtattr_cstr(buf: &mut Vec<u8>, rta_type: u16, s: &str) {
    let mut payload = Vec::with_capacity(s.len() + 1);
    payload.extend_from_slice(s.as_bytes());
    payload.push(0);
    push_rtattr(buf, rta_type, &payload);
}

pub(super) fn finalize_nlmsg(
    msg_type: u16,
    flags: u16,
    seq: u32,
    body_and_attrs: &[u8],
) -> Vec<u8> {
    let total_len = nlmsg_align(NLMSG_HDRLEN + body_and_attrs.len());
    let mut out = Vec::with_capacity(total_len);
    let hdr = NlMsgHdr {
        nlmsg_len: total_len as u32,
        nlmsg_type: msg_type,
        nlmsg_flags: flags,
        nlmsg_seq: seq,
        nlmsg_pid: 0,
    };
    push_struct(&mut out, &hdr);
    out.extend_from_slice(body_and_attrs);
    if total_len > out.len() {
        out.resize(total_len, 0);
    }
    out
}

/// Encode `RTM_NEWLINK` creating a `veth` pair `(host_ifname, peer_ifname)` in `peer_netns`.
pub fn encode_rtm_newlink_veth(
    seq: u32,
    host_ifname: &str,
    peer_ifname: &str,
    peer_netns: PeerNetnsTarget,
) -> ApiResult<Vec<u8>> {
    validate_ifname(host_ifname)?;
    validate_ifname(peer_ifname)?;

    let mut peer_payload = Vec::with_capacity(48);
    push_struct(&mut peer_payload, &IfInfoMsg::default());
    push_rtattr_cstr(&mut peer_payload, IFLA_IFNAME, peer_ifname);
    match peer_netns {
        PeerNetnsTarget::NetnsFd(fd) => {
            push_rtattr(
                &mut peer_payload,
                IFLA_NET_NS_FD,
                &(fd as u32).to_ne_bytes(),
            );
        }
        PeerNetnsTarget::NetnsPid(pid) => {
            push_rtattr(&mut peer_payload, IFLA_NET_NS_PID, &pid.to_ne_bytes());
        }
    }

    let mut info_data_payload = Vec::with_capacity(4 + peer_payload.len());
    push_rtattr(&mut info_data_payload, VETH_INFO_PEER, &peer_payload);

    let mut linkinfo_payload = Vec::with_capacity(16 + info_data_payload.len());
    push_rtattr_cstr(&mut linkinfo_payload, IFLA_INFO_KIND, "veth");
    push_rtattr(&mut linkinfo_payload, IFLA_INFO_DATA, &info_data_payload);

    let mut body = Vec::with_capacity(32 + linkinfo_payload.len());
    push_struct(&mut body, &IfInfoMsg::default());
    push_rtattr_cstr(&mut body, IFLA_IFNAME, host_ifname);
    push_rtattr(&mut body, IFLA_LINKINFO, &linkinfo_payload);

    Ok(finalize_nlmsg(
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE,
        seq,
        &body,
    ))
}

/// Encode `RTM_GETLINK` looking up an interface by `IFLA_IFNAME`.
pub fn encode_rtm_getlink(seq: u32, ifname: &str) -> ApiResult<Vec<u8>> {
    validate_ifname(ifname)?;
    let mut body = Vec::with_capacity(36);
    push_struct(&mut body, &IfInfoMsg::default());
    push_rtattr_cstr(&mut body, IFLA_IFNAME, ifname);
    Ok(finalize_nlmsg(RTM_GETLINK, NLM_F_REQUEST, seq, &body))
}

/// Encode `RTM_NEWLINK` bringing `ifindex` UP (`ifi_flags = IFF_UP, ifi_change = IFF_UP`).
pub fn encode_rtm_setlink_up(seq: u32, ifindex: i32) -> Vec<u8> {
    let mut body = Vec::with_capacity(16);
    let ifi = IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        ifi_pad: 0,
        ifi_type: 0,
        ifi_index: ifindex,
        ifi_flags: libc::IFF_UP as u32,
        ifi_change: libc::IFF_UP as u32,
    };
    push_struct(&mut body, &ifi);
    finalize_nlmsg(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq, &body)
}

/// Encode `RTM_DELLINK` deleting an interface by `IFLA_IFNAME`.
pub fn encode_rtm_dellink(seq: u32, ifname: &str) -> ApiResult<Vec<u8>> {
    validate_ifname(ifname)?;
    let mut body = Vec::with_capacity(36);
    push_struct(&mut body, &IfInfoMsg::default());
    push_rtattr_cstr(&mut body, IFLA_IFNAME, ifname);
    Ok(finalize_nlmsg(
        RTM_DELLINK,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        &body,
    ))
}

/// Encode `RTM_NEWADDR` assigning an IPv4 `addr/prefix_len` CIDR (`IFA_LOCAL` + `IFA_ADDRESS`).
pub fn encode_rtm_newaddr_ipv4(
    seq: u32,
    ifindex: u32,
    addr: Ipv4Addr,
    prefix_len: u8,
) -> ApiResult<Vec<u8>> {
    if prefix_len > 32 {
        return Err(ApiError::invalid_argument(format!(
            "invalid IPv4 prefix length {prefix_len} > 32"
        )));
    }
    let mut body = Vec::with_capacity(32);
    let ifa = IfAddrMsg {
        ifa_family: libc::AF_INET as u8,
        ifa_prefixlen: prefix_len,
        ifa_flags: IFA_F_PERMANENT,
        ifa_scope: RT_SCOPE_UNIVERSE,
        ifa_index: ifindex,
    };
    push_struct(&mut body, &ifa);
    let octets = addr.octets();
    push_rtattr(&mut body, IFA_LOCAL, &octets);
    push_rtattr(&mut body, IFA_ADDRESS, &octets);
    if prefix_len <= 30 {
        let bcast = (u32::from(addr) | !ipv4_prefix_mask(prefix_len)).to_be_bytes();
        push_rtattr(&mut body, IFA_BROADCAST, &bcast);
    }

    Ok(finalize_nlmsg(
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
        &body,
    ))
}

/// Encode `RTM_NEWROUTE` adding an IPv4 unicast default route (`0.0.0.0/0`) via `gateway`.
pub fn encode_rtm_newroute_default_ipv4(
    seq: u32,
    gateway: Ipv4Addr,
    oif_index: Option<u32>,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(32);
    let rtm = RtMsg {
        rtm_family: libc::AF_INET as u8,
        rtm_dst_len: 0,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: RT_TABLE_MAIN,
        rtm_protocol: RTPROT_BOOT,
        rtm_scope: RT_SCOPE_UNIVERSE,
        rtm_type: RTN_UNICAST,
        rtm_flags: 0,
    };
    push_struct(&mut body, &rtm);
    push_rtattr(&mut body, RTA_GATEWAY, &gateway.octets());
    if let Some(oif) = oif_index {
        push_rtattr(&mut body, RTA_OIF, &oif.to_ne_bytes());
    }
    finalize_nlmsg(
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
        &body,
    )
}

pub(super) fn read_nlmsghdr(buf: &[u8]) -> Option<NlMsgHdr> {
    if buf.len() < NLMSG_HDRLEN {
        return None;
    }
    let nlmsg_len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let nlmsg_type = u16::from_ne_bytes([buf[4], buf[5]]);
    let nlmsg_flags = u16::from_ne_bytes([buf[6], buf[7]]);
    let nlmsg_seq = u32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let nlmsg_pid = u32::from_ne_bytes([buf[12], buf[13], buf[14], buf[15]]);
    Some(NlMsgHdr {
        nlmsg_len,
        nlmsg_type,
        nlmsg_flags,
        nlmsg_seq,
        nlmsg_pid,
    })
}

/// Parse a `NLMSG_ERROR` (`NLMSG_ACK` when `error == 0`, or `-errno` failure) matching `expected_seq`.
pub fn decode_nlmsg_ack(buf: &[u8], expected_seq: u32) -> Result<Option<()>, i32> {
    let mut offset = 0usize;
    while offset + NLMSG_HDRLEN <= buf.len() {
        let Some(hdr) = read_nlmsghdr(&buf[offset..]) else {
            break;
        };
        let frame_len = hdr.nlmsg_len as usize;
        if frame_len < NLMSG_HDRLEN || offset + frame_len > buf.len() {
            return Err(libc::EPROTO);
        }
        if hdr.nlmsg_seq == expected_seq && hdr.nlmsg_type == NLMSG_ERROR {
            if frame_len < NLMSG_HDRLEN + 4 {
                return Err(libc::EPROTO);
            }
            let err_off = offset + NLMSG_HDRLEN;
            let raw_err = i32::from_ne_bytes([
                buf[err_off],
                buf[err_off + 1],
                buf[err_off + 2],
                buf[err_off + 3],
            ]);
            return if raw_err == 0 {
                Ok(Some(()))
            } else {
                Err(raw_err.unsigned_abs() as i32)
            };
        }
        offset += nlmsg_align(frame_len);
    }
    Ok(None)
}

/// Parse an `RTM_NEWLINK` (or `NLMSG_ERROR`) reply to `RTM_GETLINK` and extract `ifi_index`.
pub fn decode_rtm_getlink_ifindex(buf: &[u8], expected_seq: u32) -> Result<Option<i32>, i32> {
    let mut offset = 0usize;
    while offset + NLMSG_HDRLEN <= buf.len() {
        let Some(hdr) = read_nlmsghdr(&buf[offset..]) else {
            break;
        };
        let frame_len = hdr.nlmsg_len as usize;
        if frame_len < NLMSG_HDRLEN || offset + frame_len > buf.len() {
            return Err(libc::EPROTO);
        }
        if hdr.nlmsg_seq == expected_seq {
            if hdr.nlmsg_type == RTM_NEWLINK {
                if frame_len < NLMSG_HDRLEN + std::mem::size_of::<IfInfoMsg>() {
                    return Err(libc::EPROTO);
                }
                let idx_off = offset + NLMSG_HDRLEN + 4;
                let ifindex = i32::from_ne_bytes([
                    buf[idx_off],
                    buf[idx_off + 1],
                    buf[idx_off + 2],
                    buf[idx_off + 3],
                ]);
                return Ok(Some(ifindex));
            } else if hdr.nlmsg_type == NLMSG_ERROR {
                if frame_len < NLMSG_HDRLEN + 4 {
                    return Err(libc::EPROTO);
                }
                let err_off = offset + NLMSG_HDRLEN;
                let raw_err = i32::from_ne_bytes([
                    buf[err_off],
                    buf[err_off + 1],
                    buf[err_off + 2],
                    buf[err_off + 3],
                ]);
                let errno = if raw_err < 0 { -raw_err } else { libc::EPROTO };
                return Err(errno);
            }
        }
        offset += nlmsg_align(frame_len);
    }
    Ok(None)
}
