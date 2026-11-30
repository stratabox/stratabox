//! Loopback `SIOCSIFFLAGS`, tracked `/30` subnet allocation, pure-Rust `NETLINK_ROUTE`
//! `SandboxVethLink`, persistent `TUNSETPERSIST` `SandboxTapLink`, `TUNSETOWNER`/`TUNSETGROUP`,
//! and RAII spawn lease guards ([`VethLeaseGuard`], [`TapLeaseGuard`]).

use super::netlink::{NetlinkRouteClient, PeerNetnsTarget};
use super::nftables::{apply_nftables_host, ensure_host_nat_table, render_vm_tap_nftables_ruleset};
use super::policy::ServiceEndpointRegistry;
use parking_lot::Mutex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;
use stratabox_proto::error::{ApiError, ApiResult};

/// Async-signal-safe helper bringing up `lo` (`127.0.0.1`) inside a newly created `netns`
/// via raw `SIOCSIFFLAGS` ioctl (0 subprocess spawns, ~10 microseconds).
///
/// # Safety
/// Must be called inside an isolated child `CLONE_NEWNET` network namespace prior to `execve`.
pub(crate) unsafe fn bring_up_loopback_raw() -> i32 {
    let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
    if sock < 0 {
        return *libc::__errno_location();
    }

    let mut ifr: libc::ifreq = std::mem::zeroed();
    ifr.ifr_name[0] = b'l' as libc::c_char;
    ifr.ifr_name[1] = b'o' as libc::c_char;

    if libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut ifr) != 0 {
        let err = *libc::__errno_location();
        libc::close(sock);
        return err;
    }
    ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    if libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &ifr) != 0 {
        let err = *libc::__errno_location();
        libc::close(sock);
        return err;
    }
    libc::close(sock);
    0
}

const MAX_SUBNET_SLOTS: u32 = 15_000;
static NEXT_VETH_SLOT: AtomicU32 = AtomicU32::new(1);
static ACTIVE_SUBNET_SLOTS: OnceLock<Mutex<BTreeSet<u32>>> = OnceLock::new();

fn active_subnet_slots() -> &'static Mutex<BTreeSet<u32>> {
    ACTIVE_SUBNET_SLOTS.get_or_init(|| Mutex::new(BTreeSet::new()))
}

fn subnet_ips_for_seq(seq: u32) -> (Ipv4Addr, Ipv4Addr) {
    let offset = seq * 4;
    let oct2 = ((offset >> 8) & 0xff) as u8;
    let oct3_base = (offset & 0xfc) as u8;
    let host_ip = Ipv4Addr::new(10, 233, oct2, oct3_base + 1);
    let guest_ip = Ipv4Addr::new(10, 233, oct2, oct3_base + 2);
    (host_ip, guest_ip)
}

fn seq_from_host_ip(host_ip: Ipv4Addr) -> Option<u32> {
    let [oct0, oct1, oct2, oct3] = host_ip.octets();
    if oct0 != 10 || oct1 != 233 || (oct3 & 0x03) != 1 {
        return None;
    }
    let offset = (u32::from(oct2) << 8) | u32::from(oct3 - 1);
    let seq = offset / 4;
    (1..=MAX_SUBNET_SLOTS).contains(&seq).then_some(seq)
}

/// Allocate an unused `/30` point-to-point IPv4 subnet in `10.233.0.0/16` whose host `veth`/`tap`
/// interface does not already exist in `/sys/class/net`, recording the active slot so concurrent
/// or long-lived sandboxes never collide on a live `/30` subnet or clobber a live peer interface.
pub(crate) fn allocate_point_to_point_subnet() -> ApiResult<(u32, Ipv4Addr, Ipv4Addr)> {
    let pid_mod = std::process::id() % 1000;
    let pid_seed = (std::process::id() % 200) * 64;
    let mut guard = active_subnet_slots().lock();

    for _ in 0..MAX_SUBNET_SLOTS {
        let seq = (pid_seed + NEXT_VETH_SLOT.fetch_add(1, Ordering::Relaxed)) % MAX_SUBNET_SLOTS + 1;
        if guard.contains(&seq) {
            continue;
        }
        let veth_sys = format!("/sys/class/net/dv{pid_mod}_{seq}");
        let tap_sys = format!("/sys/class/net/dt{pid_mod}_{seq}");
        if Path::new(&veth_sys).exists() || Path::new(&tap_sys).exists() {
            continue;
        }
        guard.insert(seq);
        let (host_ip, guest_ip) = subnet_ips_for_seq(seq);
        return Ok((seq, host_ip, guest_ip));
    }

    Err(ApiError::resource_exhausted(
        "exhausted all 15000 point-to-point /30 sandbox network slots in 10.233.0.0/16",
    ))
}

pub(crate) fn release_point_to_point_subnet_for_ip(host_ip: Ipv4Addr) {
    if let Some(seq) = seq_from_host_ip(host_ip) {
        active_subnet_slots().lock().remove(&seq);
    }
}

pub(crate) fn reserve_point_to_point_subnet_for_ip(host_ip: Ipv4Addr) {
    if let Some(seq) = seq_from_host_ip(host_ip) {
        active_subnet_slots().lock().insert(seq);
    }
}

/// Dedicated `/30` host<->sandbox `veth` link (`10.233.<a>.<b>/30`) provisioned directly via
/// pure-Rust `AF_NETLINK` / `NETLINK_ROUTE` with zero external subprocesses.
#[derive(Debug, Clone)]
pub struct SandboxVethLink {
    pub host_ifname: String,
    pub host_ip: Ipv4Addr,
    pub guest_ip: Ipv4Addr,
}

impl SandboxVethLink {
    /// Provision a point-to-point `/30` `veth` pair attaching `eth0` directly inside
    /// `sandbox_pid`'s `netns` over raw `NETLINK_ROUTE` sockets.
    pub fn setup_for_pid(sandbox_pid: u32) -> ApiResult<Self> {
        let _ = ensure_host_nat_table();
        let (seq, host_ip, guest_ip) = allocate_point_to_point_subnet()?;
        let host_ifname = format!("dv{}_{}", std::process::id() % 1000, seq);

        let mut host_nl = match NetlinkRouteClient::open() {
            Ok(nl) => nl,
            Err(e) => {
                release_point_to_point_subnet_for_ip(host_ip);
                return Err(e);
            }
        };

        let (netns_fd, mut guest_nl) = match NetlinkRouteClient::open_for_pid(sandbox_pid) {
            Ok(pair) => pair,
            Err(e) => {
                release_point_to_point_subnet_for_ip(host_ip);
                return Err(e);
            }
        };

        if let Err(e) = host_nl.create_veth_pair(
            &host_ifname,
            "eth0",
            PeerNetnsTarget::NetnsFd(netns_fd.as_raw_fd()),
        ) {
            release_point_to_point_subnet_for_ip(host_ip);
            return Err(e);
        }
        drop(netns_fd);

        let link = Self {
            host_ifname,
            host_ip,
            guest_ip,
        };

        if let Err(e) =
            Self::configure_netlink_addrs(&mut host_nl, &mut guest_nl, &link.host_ifname, host_ip, guest_ip)
        {
            link.teardown();
            return Err(e);
        }

        Ok(link)
    }

    fn configure_netlink_addrs(
        host_nl: &mut NetlinkRouteClient,
        guest_nl: &mut NetlinkRouteClient,
        host_ifname: &str,
        host_ip: Ipv4Addr,
        guest_ip: Ipv4Addr,
    ) -> ApiResult<()> {
        let host_ifindex = host_nl.set_link_up(host_ifname)?;
        host_nl.add_ipv4_addr(host_ifindex as u32, host_ip, 30)?;

        let _ = guest_nl.set_link_up("lo")?;
        let eth0_ifindex = guest_nl.set_link_up("eth0")?;
        guest_nl.add_ipv4_addr(eth0_ifindex as u32, guest_ip, 30)?;
        guest_nl.add_default_ipv4_route(host_ip, Some(eth0_ifindex as u32))?;
        Ok(())
    }

    pub fn teardown(&self) {
        if let Ok(mut nl) = NetlinkRouteClient::open() {
            let _ = nl.delete_link(&self.host_ifname);
        }
        release_point_to_point_subnet_for_ip(self.host_ip);
    }
}

/// Scoped RAII guard for an optional [`SandboxVethLink`] during container spawn; tears down
/// automatically on early return/cancellation unless [`Self::commit`] transfers ownership.
pub(crate) struct VethLeaseGuard(Option<SandboxVethLink>);

impl VethLeaseGuard {
    pub(crate) fn new(veth: Option<SandboxVethLink>) -> Self {
        Self(veth)
    }

    pub(crate) fn commit(mut self) -> Option<SandboxVethLink> {
        self.0.take()
    }
}

impl Drop for VethLeaseGuard {
    fn drop(&mut self) {
        if let Some(ref veth) = self.0 {
            veth.teardown();
        }
    }
}

const IFF_TAP: libc::c_short = 0x0002;
const IFF_NO_PI: libc::c_short = 0x1000;
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNSETPERSIST: libc::c_ulong = 0x4004_54cb;
const TUNSETOWNER: libc::c_ulong = 0x4004_54cc;
const TUNSETGROUP: libc::c_ulong = 0x4004_54ce;

fn create_persistent_tap_device(
    ifname: &str,
    owner_uid: Option<u32>,
    owner_gid: Option<u32>,
) -> ApiResult<()> {
    if ifname.is_empty() || ifname.len() >= libc::IFNAMSIZ {
        return Err(ApiError::invalid_argument(format!(
            "invalid TAP interface name '{ifname}'"
        )));
    }

    let raw_fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if raw_fd < 0 {
        return Err(ApiError::internal(format!(
            "failed opening /dev/net/tun to create TAP '{ifname}': {}",
            io::Error::last_os_error()
        )));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (i, &b) in ifname.as_bytes().iter().enumerate() {
        ifr.ifr_name[i] = b as libc::c_char;
    }
    ifr.ifr_ifru.ifru_flags = IFF_TAP | IFF_NO_PI;

    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as _, &mut ifr) } != 0 {
        return Err(ApiError::internal(format!(
            "ioctl(TUNSETIFF) failed creating TAP '{ifname}': {}",
            io::Error::last_os_error()
        )));
    }

    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETPERSIST as _, 1 as libc::c_ulong) } != 0 {
        return Err(ApiError::internal(format!(
            "ioctl(TUNSETPERSIST, 1) failed for TAP '{ifname}': {}",
            io::Error::last_os_error()
        )));
    }

    if let Some(uid) = owner_uid {
        if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETOWNER as _, uid as libc::c_ulong) } != 0 {
            let _ = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETPERSIST as _, 0 as libc::c_ulong) };
            return Err(ApiError::internal(format!(
                "ioctl(TUNSETOWNER, {uid}) failed for TAP '{ifname}': {}",
                io::Error::last_os_error()
            )));
        }
    }

    if let Some(gid) = owner_gid {
        if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETGROUP as _, gid as libc::c_ulong) } != 0 {
            let _ = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETPERSIST as _, 0 as libc::c_ulong) };
            return Err(ApiError::internal(format!(
                "ioctl(TUNSETGROUP, {gid}) failed for TAP '{ifname}': {}",
                io::Error::last_os_error()
            )));
        }
    }

    Ok(())
}

/// Dedicated `/30` host<->VM `tap` link (`10.233.<a>.<b>/30`) paired with a per-VM host-side
/// `nftables` firewall (`table inet stratabox_vm_<ifname>`).
#[derive(Debug, Clone)]
pub struct SandboxTapLink {
    pub host_ifname: String,
    pub host_ip: Ipv4Addr,
    pub guest_ip: Ipv4Addr,
    pub guest_mac: String,
    pub nft_table: String,
}

impl SandboxTapLink {
    /// Provision a persistent TAP device on the host and install its initial host-side `nftables`
    /// firewall before booting the VM so there is zero unfirewalled window.
    pub fn setup(
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
        registry: &ServiceEndpointRegistry,
        dns_servers: &[String],
    ) -> ApiResult<Self> {
        Self::setup_with_owner(rules, custom_allowlist, registry, dns_servers, None, None)
    }

    /// Provision a persistent TAP device optionally owned by `owner_uid`/`owner_gid`.
    pub fn setup_with_owner(
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
        registry: &ServiceEndpointRegistry,
        dns_servers: &[String],
        owner_uid: Option<u32>,
        owner_gid: Option<u32>,
    ) -> ApiResult<Self> {
        ensure_host_nat_table()?;

        let (seq, host_ip, guest_ip) = allocate_point_to_point_subnet()?;
        let host_ifname = format!("dt{}_{}", std::process::id() % 1000, seq);
        let octs = guest_ip.octets();
        let guest_mac = format!(
            "06:00:{:02x}:{:02x}:{:02x}:{:02x}",
            octs[0], octs[1], octs[2], octs[3]
        );
        let nft_table = format!("stratabox_vm_{host_ifname}");

        if let Err(e) = create_persistent_tap_device(&host_ifname, owner_uid, owner_gid) {
            release_point_to_point_subnet_for_ip(host_ip);
            return Err(e);
        }

        let link = Self {
            host_ifname,
            host_ip,
            guest_ip,
            guest_mac,
            nft_table,
        };

        let setup_res = (|| -> ApiResult<()> {
            let mut host_nl = NetlinkRouteClient::open()?;
            let tap_ifindex = host_nl.set_link_up(&link.host_ifname)?;
            host_nl.add_ipv4_addr(tap_ifindex as u32, link.host_ip, 30)?;
            link.update_network_rules(rules, custom_allowlist, registry, dns_servers)?;
            Ok(())
        })();

        if let Err(e) = setup_res {
            link.teardown();
            return Err(e);
        }

        Ok(link)
    }

    pub fn set_owner(&self, owner_uid: Option<u32>, owner_gid: Option<u32>) -> ApiResult<()> {
        set_tap_device_owner(&self.host_ifname, owner_uid, owner_gid)
    }

    pub fn owner_uid_gid(&self) -> io::Result<(Option<u32>, Option<u32>)> {
        let parse_sysfs_id = |attr: &str| -> io::Result<Option<u32>> {
            let path = format!("/sys/class/net/{}/{attr}", self.host_ifname);
            let raw = fs::read_to_string(path)?;
            let parsed = raw
                .trim()
                .parse::<i64>()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if parsed < 0 {
                Ok(None)
            } else {
                u32::try_from(parsed)
                    .map(Some)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
            }
        };
        Ok((parse_sysfs_id("owner")?, parse_sysfs_id("group")?))
    }

    pub fn update_network_rules(
        &self,
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
        registry: &ServiceEndpointRegistry,
        dns_servers: &[String],
    ) -> ApiResult<()> {
        let script = render_vm_tap_nftables_ruleset(
            &self.nft_table,
            &self.host_ifname,
            self.host_ip,
            rules,
            custom_allowlist,
            registry,
            dns_servers,
        )?;
        apply_nftables_host(&script)
    }

    pub fn teardown(&self) {
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", &self.nft_table])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if let Ok(mut nl) = NetlinkRouteClient::open() {
            let _ = nl.delete_link(&self.host_ifname);
        }
        release_point_to_point_subnet_for_ip(self.host_ip);
    }
}

/// Scoped RAII guard for an optional [`SandboxTapLink`] during MicroVM/FullVM spawn; tears down
/// automatically on early return/cancellation unless [`Self::commit`] transfers ownership.
pub(crate) struct TapLeaseGuard(Option<SandboxTapLink>);

impl TapLeaseGuard {
    pub(crate) fn new(tap: Option<SandboxTapLink>) -> Self {
        Self(tap)
    }

    pub(crate) fn as_ref(&self) -> Option<&SandboxTapLink> {
        self.0.as_ref()
    }

    pub(crate) fn commit(mut self) -> Option<SandboxTapLink> {
        self.0.take()
    }
}

impl Drop for TapLeaseGuard {
    fn drop(&mut self) {
        if let Some(ref tap) = self.0 {
            tap.teardown();
        }
    }
}

/// Update the owner UID and/or GID of an existing persistent TAP device via Linux
/// `TUNSETIFF` + `TUNSETOWNER` / `TUNSETGROUP` ioctls on `/dev/net/tun`.
pub fn set_tap_device_owner(
    ifname: &str,
    owner_uid: Option<u32>,
    owner_gid: Option<u32>,
) -> ApiResult<()> {
    if owner_uid.is_none() && owner_gid.is_none() {
        return Ok(());
    }
    if ifname.is_empty() || ifname.len() >= libc::IFNAMSIZ {
        return Err(ApiError::invalid_argument(format!(
            "invalid TAP interface name '{ifname}'"
        )));
    }

    let raw_fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if raw_fd < 0 {
        return Err(ApiError::internal(format!(
            "failed opening /dev/net/tun to set owner on '{ifname}': {}",
            io::Error::last_os_error()
        )));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (i, &b) in ifname.as_bytes().iter().enumerate() {
        ifr.ifr_name[i] = b as libc::c_char;
    }
    ifr.ifr_ifru.ifru_flags = IFF_TAP | IFF_NO_PI;

    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as _, &mut ifr) } != 0 {
        return Err(ApiError::internal(format!(
            "ioctl(TUNSETIFF) failed for TAP '{ifname}': {}",
            io::Error::last_os_error()
        )));
    }

    if let Some(uid) = owner_uid {
        if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETOWNER as _, uid as libc::c_ulong) } != 0 {
            return Err(ApiError::internal(format!(
                "ioctl(TUNSETOWNER, {uid}) failed for TAP '{ifname}': {}",
                io::Error::last_os_error()
            )));
        }
    }

    if let Some(gid) = owner_gid {
        if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETGROUP as _, gid as libc::c_ulong) } != 0 {
            return Err(ApiError::internal(format!(
                "ioctl(TUNSETGROUP, {gid}) failed for TAP '{ifname}': {}",
                io::Error::last_os_error()
            )));
        }
    }

    Ok(())
}
