use super::messages::{finalize_nlmsg, push_struct, read_nlmsghdr};
use super::*;

#[test]
fn netlink_rtm_newlink_veth_binary_encoding_layout_and_alignment() {
    let pkt = encode_rtm_newlink_veth(7, "dv42_1", "eth0", PeerNetnsTarget::NetnsFd(19))
        .expect("encode veth RTM_NEWLINK");
    assert_eq!(pkt.len() % 4, 0, "netlink packet must be 4-byte aligned");

    let hdr = read_nlmsghdr(&pkt).expect("valid nlmsghdr");
    assert_eq!(hdr.nlmsg_len as usize, pkt.len());
    assert_eq!(hdr.nlmsg_type, RTM_NEWLINK);
    assert_eq!(
        hdr.nlmsg_flags,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE
    );
    assert_eq!(hdr.nlmsg_seq, 7);
    assert_eq!(hdr.nlmsg_pid, 0);

    assert!(pkt[16..32].iter().all(|&b| b == 0));

    assert_eq!(u16::from_ne_bytes([pkt[32], pkt[33]]), 11);
    assert_eq!(u16::from_ne_bytes([pkt[34], pkt[35]]), IFLA_IFNAME);
    assert_eq!(&pkt[36..43], b"dv42_1\0");
    assert_eq!(pkt[43], 0);

    let linkinfo_len = u16::from_ne_bytes([pkt[44], pkt[45]]) as usize;
    assert_eq!(u16::from_ne_bytes([pkt[46], pkt[47]]), IFLA_LINKINFO);
    assert_eq!(44 + nlmsg_align(linkinfo_len), pkt.len());

    assert_eq!(u16::from_ne_bytes([pkt[48], pkt[49]]), 9);
    assert_eq!(u16::from_ne_bytes([pkt[50], pkt[51]]), IFLA_INFO_KIND);
    assert_eq!(&pkt[52..57], b"veth\0");
    assert_eq!(&pkt[57..60], &[0, 0, 0]);

    assert_eq!(u16::from_ne_bytes([pkt[62], pkt[63]]), IFLA_INFO_DATA);
    assert_eq!(u16::from_ne_bytes([pkt[66], pkt[67]]), VETH_INFO_PEER);
    assert!(pkt[68..84].iter().all(|&b| b == 0));
    assert_eq!(u16::from_ne_bytes([pkt[84], pkt[85]]), 9);
    assert_eq!(u16::from_ne_bytes([pkt[86], pkt[87]]), IFLA_IFNAME);
    assert_eq!(&pkt[88..93], b"eth0\0");
    assert_eq!(u16::from_ne_bytes([pkt[96], pkt[97]]), 8);
    assert_eq!(u16::from_ne_bytes([pkt[98], pkt[99]]), IFLA_NET_NS_FD);
    assert_eq!(
        u32::from_ne_bytes([pkt[100], pkt[101], pkt[102], pkt[103]]),
        19
    );
    assert_eq!(pkt.len(), 104);

    let pid_pkt = encode_rtm_newlink_veth(8, "dv42_2", "eth0", PeerNetnsTarget::NetnsPid(4321))
        .expect("encode veth by pid");
    assert_eq!(
        u16::from_ne_bytes([pid_pkt[98], pid_pkt[99]]),
        IFLA_NET_NS_PID
    );
    assert_eq!(
        u32::from_ne_bytes([pid_pkt[100], pid_pkt[101], pid_pkt[102], pid_pkt[103]]),
        4321
    );
}

#[test]
fn netlink_addr_route_link_up_dellink_and_ack_error_decoding() {
    assert!(encode_rtm_dellink(1, "").is_err());
    assert!(encode_rtm_dellink(1, "interface_name_16").is_err());
    assert!(encode_rtm_dellink(1, "eth\0bad").is_err());

    let addr_pkt = encode_rtm_newaddr_ipv4(3, 11, Ipv4Addr::new(10, 233, 0, 5), 30).unwrap();
    let addr_hdr = read_nlmsghdr(&addr_pkt).unwrap();
    assert_eq!(addr_hdr.nlmsg_type, RTM_NEWADDR);
    assert_eq!(addr_pkt[16], libc::AF_INET as u8);
    assert_eq!(addr_pkt[17], 30);
    assert_eq!(
        u32::from_ne_bytes([addr_pkt[20], addr_pkt[21], addr_pkt[22], addr_pkt[23]]),
        11
    );
    assert_eq!(u16::from_ne_bytes([addr_pkt[26], addr_pkt[27]]), IFA_LOCAL);
    assert_eq!(&addr_pkt[28..32], &[10, 233, 0, 5]);
    assert_eq!(
        u16::from_ne_bytes([addr_pkt[34], addr_pkt[35]]),
        IFA_ADDRESS
    );
    assert_eq!(&addr_pkt[36..40], &[10, 233, 0, 5]);
    assert_eq!(
        u16::from_ne_bytes([addr_pkt[42], addr_pkt[43]]),
        IFA_BROADCAST
    );
    assert_eq!(&addr_pkt[44..48], &[10, 233, 0, 7]);

    let route_pkt = encode_rtm_newroute_default_ipv4(4, Ipv4Addr::new(10, 233, 0, 5), Some(2));
    let route_hdr = read_nlmsghdr(&route_pkt).unwrap();
    assert_eq!(route_hdr.nlmsg_type, RTM_NEWROUTE);
    assert_eq!(route_pkt[16], libc::AF_INET as u8);
    assert_eq!(route_pkt[17], 0);
    assert_eq!(route_pkt[20], RT_TABLE_MAIN);
    assert_eq!(route_pkt[23], RTN_UNICAST);
    assert_eq!(
        u16::from_ne_bytes([route_pkt[30], route_pkt[31]]),
        RTA_GATEWAY
    );
    assert_eq!(&route_pkt[32..36], &[10, 233, 0, 5]);
    assert_eq!(u16::from_ne_bytes([route_pkt[38], route_pkt[39]]), RTA_OIF);

    let up_pkt = encode_rtm_setlink_up(5, 9);
    assert_eq!(read_nlmsghdr(&up_pkt).unwrap().nlmsg_type, RTM_NEWLINK);
    assert_eq!(
        i32::from_ne_bytes([up_pkt[20], up_pkt[21], up_pkt[22], up_pkt[23]]),
        9
    );
    assert_eq!(
        u32::from_ne_bytes([up_pkt[24], up_pkt[25], up_pkt[26], up_pkt[27]]),
        libc::IFF_UP as u32
    );

    let del_pkt = encode_rtm_dellink(6, "dv42_1").unwrap();
    assert_eq!(read_nlmsghdr(&del_pkt).unwrap().nlmsg_type, RTM_DELLINK);

    let mut ack_stream = Vec::new();
    let other = finalize_nlmsg(NLMSG_ERROR, 0, 99, &0i32.to_ne_bytes());
    ack_stream.extend_from_slice(&other);
    assert_eq!(decode_nlmsg_ack(&ack_stream, 12), Ok(None));

    let mut ack_body = Vec::new();
    ack_body.extend_from_slice(&0i32.to_ne_bytes());
    push_struct(
        &mut ack_body,
        &NlMsgHdr {
            nlmsg_len: 16,
            nlmsg_type: RTM_NEWLINK,
            nlmsg_flags: NLM_F_REQUEST,
            nlmsg_seq: 12,
            nlmsg_pid: 1,
        },
    );
    ack_stream.extend_from_slice(&finalize_nlmsg(NLMSG_ERROR, 0, 12, &ack_body));
    assert_eq!(decode_nlmsg_ack(&ack_stream, 12), Ok(Some(())));

    let mut err_body = Vec::new();
    err_body.extend_from_slice(&(-libc::EEXIST).to_ne_bytes());
    err_body.resize(20, 0);
    let err_pkt = finalize_nlmsg(NLMSG_ERROR, 0, 13, &err_body);
    assert_eq!(decode_nlmsg_ack(&err_pkt, 13), Err(libc::EEXIST));

    let ifi = IfInfoMsg {
        ifi_index: 27,
        ..Default::default()
    };
    let mut getlink_reply_body = Vec::new();
    push_struct(&mut getlink_reply_body, &ifi);
    let getlink_reply = finalize_nlmsg(RTM_NEWLINK, 0, 21, &getlink_reply_body);
    assert_eq!(decode_rtm_getlink_ifindex(&getlink_reply, 21), Ok(Some(27)));
}
