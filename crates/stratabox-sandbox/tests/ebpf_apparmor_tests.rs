//! Integration tests for AppArmor (`stratabox-sandbox`), Landlock ABI v8, masked
//! `/proc/kpagecgroup` protection against container `uid=0`, node-global cgroup v2 eBPF
//! (`BPF_PROG_TYPE_CGROUP_SOCK_ADDR` + `BPF_MAP_TYPE_HASH_OF_MAPS` + `bpf_get_current_cgroup_id`)
//! `connect4`/`connect6`/`udp4_sendmsg`/`udp6_sendmsg` filtering, zero per-container
//! `BPF_PROG_LOAD`, IPv4-mapped IPv6 (`::ffff:a.b.c.d`) bypass prevention, atomic inner-map swaps,
//! unrestricted `cgroup_id` pass-through, SSRF private CIDR blocking, and dynamic domain resolution.

mod common;

use common::{rpc_exec, TestRuntimeGuard};
use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::os::fd::FromRawFd;
use std::sync::Arc;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, CreateSandboxRequest, QoSClass};
use stratabox_sandbox::network::{
    bpf_prog_load_syscall_count, query_cgroup_effective_bpf_prog_ids, GlobalCgroupEbpfManager,
    BPF_CGROUP_INET6_CONNECT, BPF_CGROUP_UDP6_SENDMSG,
};
use stratabox_sandbox::{
    apparmor_is_available, apply_landlock_rules_current, detect_landlock_abi_version,
    is_apparmor_profile_loaded, load_apparmor_profile_text, parse_allowlist_entries,
    query_cgroup_attached_bpf_prog_ids, render_stratabox_apparmor_profile,
    unload_apparmor_profile_text, CgroupEbpfFirewall, CgroupLimits, CgroupManager,
    DomainEndpointSpec, EndpointRule, IpProto, LandlockPathRule, SandboxRuntime, SandboxSpawnSpec,
    ServiceEndpointRegistry, BPF_CGROUP_INET4_CONNECT, BPF_CGROUP_UDP4_SENDMSG,
    LANDLOCK_RO_EXEC_DIR_RIGHTS, STRATABOX_APPARMOR_PROFILE_NAME,
};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpSocket, UdpSocket};
use uuid::Uuid;

#[tokio::test]
async fn container_root_proc_kpagecgroup_recursive_grep_apparmor_and_landlock_v8() {
    assert!(
        detect_landlock_abi_version().unwrap() >= 8,
        "expected Landlock ABI >= 8"
    );
    assert!(
        apparmor_is_available(),
        "AppArmor must be available on host"
    );

    // Bind a host abstract UNIX socket (`\0stratabox_host_abs_<uuid>`) before spawning container
    // to verify `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` blocks external abstract UDS connections.
    let abs_name = format!("stratabox_host_abs_{}", Uuid::new_v4().simple());
    let abs_sock = unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        assert!(fd >= 0);
        let mut sun: libc::sockaddr_un = std::mem::zeroed();
        sun.sun_family = libc::AF_UNIX as libc::sa_family_t;
        sun.sun_path[0] = 0;
        for (i, b) in abs_name.bytes().enumerate() {
            sun.sun_path[1 + i] = b as libc::c_char;
        }
        let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + abs_name.len())
            as libc::socklen_t;
        assert_eq!(
            libc::bind(fd, &sun as *const _ as *const libc::sockaddr, addr_len),
            0
        );
        assert_eq!(libc::listen(fd, 4), 0);
        std::os::fd::OwnedFd::from_raw_fd(fd)
    };

    let guard = TestRuntimeGuard::new_sec(false);
    let id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let (rootfs, runtime_dir) = guard.prepare_bare_rootfs(&id);

    let spawned = guard
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: id.clone(),
                request: CreateSandboxRequest {
                    init_user: "root".into(),
                    qos_class: QoSClass::LS,
                    ..Default::default()
                },
                host_runtime_dir: runtime_dir,
            },
            &rootfs,
        )
        .await
        .expect("spawn root container");

    let check_cmd = format!(
        r#"python3 - <<'PY'
import os, subprocess, socket, errno, time

assert os.getuid() == 0, f"expected uid=0 root inside container, got {{os.getuid()}}"
aa = open("/proc/self/attr/apparmor/current").read().strip()
assert aa.startswith("{STRATABOX_APPARMOR_PROFILE_NAME}") and "(enforce)" in aa, f"expected {STRATABOX_APPARMOR_PROFILE_NAME} enforce, got {{aa!r}}"

for p in ("/proc/kcore", "/proc/kpagecgroup", "/proc/kpageflags", "/proc/kpagecount", "/proc/kallsyms", "/proc/keys"):
    if os.path.exists(p):
        try:
            data = open(p, "rb").read(256)
            assert len(data) == 0, f"{{p}} leaked {{len(data)}} bytes"
        except PermissionError:
            pass

for denied_p in ("/proc/self/pagemap", "/proc/self/mem", "/etc/shadow"):
    try:
        open(denied_p, "rb").read(16)
        raise AssertionError(f"{{denied_p}} unexpectedly readable by sandbox root")
    except OSError as e:
        assert e.errno in (errno.EACCES, errno.EPERM, errno.ENOENT), (denied_p, e)

try:
    open("/.stratabox/pwn", "w").write("x")
    raise AssertionError("/.stratabox writable")
except OSError as e:
    assert e.errno in (errno.EACCES, errno.EROFS, errno.EPERM), e

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect("\0{abs_name}")
    raise AssertionError("connected to outside host abstract UNIX socket")
except OSError as e:
    assert e.errno in (errno.ECONNREFUSED, errno.EPERM, errno.EACCES), e
finally:
    s.close()

t0 = time.monotonic()
proc_grep = subprocess.run(
    ["grep", "-rn", "ffffffff8", "/proc/kallsyms", "/proc/kpagecgroup"],
    capture_output=True,
    text=True,
    timeout=5,
)
assert proc_grep.stdout.strip() == "", f"leaked kernel pointers: {{proc_grep.stdout[:200]}}"

walk_grep = subprocess.run(
    ["grep", "-rn", "stratabox_never_matches_token_9911", "/proc"],
    capture_output=True,
    text=True,
    timeout=5,
)
dt = time.monotonic() - t0
assert walk_grep.stdout.strip() == ""
print(f"ROOT_LSM_OK elapsed={{dt:.3f}}s aa={{aa}}")
PY"#
    );

    let res = rpc_exec(&guard.runtime, &id, &spawned.aether_endpoint, &check_cmd).await;
    assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
    assert!(res.stdout.contains("ROOT_LSM_OK"), "stdout: {}", res.stdout);

    guard.runtime.stop(&id).await.unwrap();
    drop(abs_sock);

    let strict_prof_name = format!("stratabox_strict_test_{}", std::process::id());
    let strict_prof = render_stratabox_apparmor_profile(&strict_prof_name, true);
    load_apparmor_profile_text(&strict_prof).expect("load strict test AppArmor profile");

    let tmp_sock_dir = tempfile::tempdir().unwrap();
    let fake_sock = tmp_sock_dir.path().join("aether.sock");
    fs::write(&fake_sock, b"sock").unwrap();
    let fake_log = tmp_sock_dir.path().join("aether.log");
    fs::write(&fake_log, b"secret_log").unwrap();

    let py_standalone = format!(
        r#"
import os, errno
with open("/proc/self/attr/apparmor/exec", "wb") as f:
    f.write(b"exec {strict_prof_name}")
os.execl("/usr/bin/python3", "python3", "-c", '''
import errno
assert open("/proc/self/attr/apparmor/current").read().strip() == "{strict_prof_name} (enforce)"
for p in ("/proc/kpagecgroup", {sock_p:?}, {log_p:?}):
    try:
        open(p, "rb").read(8)
        raise SystemExit(f"UNEXPECTED_OPEN:{{p}}")
    except OSError as e:
        assert e.errno == errno.EACCES, (p, e)
print("STANDALONE_APPARMOR_EACCES_OK")
''')
"#,
        sock_p = fake_sock.to_string_lossy(),
        log_p = fake_log.to_string_lossy(),
    );
    let aa_out = std::process::Command::new("python3")
        .args(["-c", &py_standalone])
        .output()
        .unwrap();
    unload_apparmor_profile_text(&strict_prof).unwrap();
    assert!(
        aa_out.status.success()
            && String::from_utf8_lossy(&aa_out.stdout).contains("STANDALONE_APPARMOR_EACCES_OK"),
        "standalone AppArmor check failed: stdout={} stderr={}",
        String::from_utf8_lossy(&aa_out.stdout),
        String::from_utf8_lossy(&aa_out.stderr)
    );

    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let rules = vec![LandlockPathRule::new("/usr", LANDLOCK_RO_EXEC_DIR_RIGHTS)];
        apply_landlock_rules_current(&rules).expect("apply Landlock v8");
        let err = fs::File::open("/proc/kpagecgroup").unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EACCES));
        unsafe { libc::_exit(0) };
    }
    let mut st: libc::c_int = 0;
    unsafe {
        libc::waitpid(pid, &mut st, 0);
    }
    assert!(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0);
}

#[tokio::test]
async fn cgroup_v2_ebpf_global_hash_of_maps_connect4_connect6_ipv4_mapped_and_zero_per_container_prog_load(
) {
    let guard = TestRuntimeGuard::new_sec(true);

    // `TestRuntimeGuard::new_sec` already initialized the parent cgroup via its FnCall pool slots.
    // Record `BPF_PROG_LOAD` count before spawning containers: container spawns must execute zero
    // `BPF_PROG_LOAD` syscalls.
    let prog_loads_before_spawn = bpf_prog_load_syscall_count();

    let id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let (rootfs, runtime_dir) = guard.prepare_bare_rootfs(&id);

    let spawned = guard
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: id.clone(),
                request: CreateSandboxRequest::default(),
                host_runtime_dir: runtime_dir,
            },
            &rootfs,
        )
        .await
        .expect("spawn container with pure-Rust Netlink veth + global cgroup eBPF");

    assert_eq!(
        bpf_prog_load_syscall_count(),
        prog_loads_before_spawn,
        "container spawn must perform ZERO BPF_PROG_LOAD syscalls"
    );

    // Verify programs are attached once on the parent cgroup root (`guard.cgroup_parent`) and
    // not directly attached to the container leaf (`cg_leaf`), while inherited as effective.
    let parent_cg = stratabox_sandbox::CgroupLeaf::from_path(&guard.cgroup_parent);
    let cg_leaf = stratabox_sandbox::CgroupLeaf::from_path(spawned.cgroup_path.as_ref().unwrap());
    let container_cgroup_id = cg_leaf.cgroup_id().unwrap();

    for attach_type in [
        BPF_CGROUP_INET4_CONNECT,
        BPF_CGROUP_INET6_CONNECT,
        BPF_CGROUP_UDP4_SENDMSG,
        BPF_CGROUP_UDP6_SENDMSG,
    ] {
        let parent_ids = query_cgroup_attached_bpf_prog_ids(&parent_cg, attach_type).unwrap();
        let leaf_direct_ids = query_cgroup_attached_bpf_prog_ids(&cg_leaf, attach_type).unwrap();
        let leaf_effective_ids =
            query_cgroup_effective_bpf_prog_ids(&cg_leaf, attach_type).unwrap();
        assert_eq!(
            parent_ids.len(),
            1,
            "expected 1 global program on parent cgroup for attach_type={attach_type}, got {parent_ids:?}"
        );
        assert!(
            leaf_direct_ids.is_empty(),
            "leaf cgroup must have 0 directly attached BPF programs (got {leaf_direct_ids:?})"
        );
        assert_eq!(
            leaf_effective_ids, parent_ids,
            "leaf cgroup must inherit parent global BPF program"
        );
    }

    // Verify `container_cgroup_id` is present in both IPv4 and IPv6 outer `HASH_OF_MAPS`.
    let (v4_map_id_0, v6_map_id_0) = GlobalCgroupEbpfManager::global()
        .lookup_sandbox_inner_map_ids(&guard.cgroup_parent, container_cgroup_id)
        .unwrap();
    assert!(
        v4_map_id_0.is_some() && v6_map_id_0.is_some(),
        "expected cgroup_id {container_cgroup_id} in outer v4/v6 HASH_OF_MAPS, got ({v4_map_id_0:?}, {v6_map_id_0:?})"
    );

    let veth = guard.runtime.container_veth_link(&id).expect("veth link");
    let host_ip = veth.host_ip;
    let octets = host_ip.octets();
    let subnet_cidr = format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2]);

    let tcp_exact = TcpListener::bind((host_ip, 0)).await.unwrap();
    let port_exact = tcp_exact.local_addr().unwrap().port();
    let tcp_lpm = TcpListener::bind((host_ip, 0)).await.unwrap();
    let port_lpm = tcp_lpm.local_addr().unwrap().port();
    let tcp_blocked = TcpListener::bind((host_ip, 0)).await.unwrap();
    let port_blocked = tcp_blocked.local_addr().unwrap().port();

    // Dual-stack IPv6 listener (`[::]:0` with `IPV6_V6ONLY = 0`) accepting IPv4-mapped IPv6
    // connections (`::ffff:<host_ip>`) from the container over the Netlink veth pair.
    let dual_sock = TcpSocket::new_v6().unwrap();
    let raw_dual = std::os::fd::AsRawFd::as_raw_fd(&dual_sock);
    unsafe {
        let zero: libc::c_int = 0;
        libc::setsockopt(
            raw_dual,
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            (&zero as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    dual_sock
        .bind(std::net::SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::UNSPECIFIED,
            0,
            0,
            0,
        )))
        .unwrap();
    let tcp_dual_v6 = dual_sock.listen(16).unwrap();
    let port_v4_mapped_v6 = tcp_dual_v6.local_addr().unwrap().port();

    let udp_srv = Arc::new(UdpSocket::bind((host_ip, 0)).await.unwrap());
    let port_udp = udp_srv.local_addr().unwrap().port();

    for (listener, tag) in [
        (tcp_exact, b"EXACT_HASH_OK\n".as_slice()),
        (tcp_lpm, b"CIDR_LPM_OK\n".as_slice()),
        (tcp_blocked, b"NEVER_REACHED\n".as_slice()),
        (tcp_dual_v6, b"V4_MAPPED_V6_OK\n".as_slice()),
    ] {
        let payload = tag.to_vec();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let _ = s.write_all(&payload).await;
                let _ = s.shutdown().await;
            }
        });
    }
    let udp_clone = Arc::clone(&udp_srv);
    tokio::spawn(async move {
        let mut buf = [0u8; 128];
        while let Ok((n, peer)) = udp_clone.recv_from(&mut buf).await {
            let _ = udp_clone.send_to(&buf[..n], peer).await;
        }
    });

    guard
        .runtime
        .service_registry()
        .allow_private_cidr(&format!("{host_ip}/32"))
        .unwrap();
    guard.runtime.service_registry().register_service(
        "svc_exact",
        vec![EndpointRule::tcp(format!("{host_ip}/32"), port_exact)],
    );
    guard
        .runtime
        .service_registry()
        .register_service("svc_lpm", vec![EndpointRule::tcp(&subnet_cidr, port_lpm)]);

    // Stage 0 (default-deny): verify IPv4, UDP, IPv4-mapped IPv6 (`::ffff:<host_ip>`), and pure IPv6
    // all fail with `EPERM` (errno 1), while IPv6 loopback `::1` succeeds.
    let probe_py = format!(
        r#"python3 - <<'PY'
import socket, errno, threading

def tcp_probe(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.5)
    try:
        s.connect(("{host_ip}", port))
        msg = s.recv(32).decode().strip()
        s.close()
        return f"OK:{{msg}}"
    except OSError as e:
        s.close()
        return f"ERR:{{e.errno}}"

def v6_mapped_probe(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.settimeout(1.5)
    try:
        s.connect(("::ffff:{host_ip}", port))
        msg = s.recv(32).decode().strip()
        s.close()
        return f"OK:{{msg}}"
    except OSError as e:
        s.close()
        return f"ERR:{{e.errno}}"

def udp_probe(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.0)
    try:
        s.sendto(b"UDP_PING", ("{host_ip}", port))
        data, _ = s.recvfrom(32)
        s.close()
        return f"OK:{{data.decode()}}"
    except OSError as e:
        s.close()
        return f"ERR:{{e.errno}}"

def v6_loopback_probe():
    srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    srv.bind(("::1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    def accept_once():
        c, _ = srv.accept()
        c.sendall(b"LO6_OK")
        c.close()
    t = threading.Thread(target=accept_once, daemon=True)
    t.start()
    cli = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    cli.settimeout(1.5)
    cli.connect(("::1", port))
    out = cli.recv(16).decode()
    cli.close()
    srv.close()
    return out

print("EXACT=" + tcp_probe({port_exact}))
print("LPM=" + tcp_probe({port_lpm}))
print("BLOCKED=" + tcp_probe({port_blocked}))
print("V4MAP=" + v6_mapped_probe({port_v4_mapped_v6}))
print("UDP=" + udp_probe({port_udp}))
print("LO6=" + v6_loopback_probe())
PY"#
    );

    let r0 = rpc_exec(&guard.runtime, &id, &spawned.aether_endpoint, &probe_py).await;
    assert_eq!(r0.exit_code, 0, "stderr: {}", r0.stderr);
    assert!(r0.stdout.contains("EXACT=ERR:1"), "got: {}", r0.stdout);
    assert!(r0.stdout.contains("LPM=ERR:1"), "got: {}", r0.stdout);
    assert!(r0.stdout.contains("BLOCKED=ERR:1"), "got: {}", r0.stdout);
    assert!(
        r0.stdout.contains("V4MAP=ERR:1"),
        "IPv4-mapped IPv6 must fail with EPERM under default-deny, got: {}",
        r0.stdout
    );
    assert!(r0.stdout.contains("UDP=ERR:1"), "got: {}", r0.stdout);
    assert!(r0.stdout.contains("LO6=LO6_OK"), "got: {}", r0.stdout);

    // Stage 1: enable `svc_exact: true`, UDP allowlist, and `host_ip:port_v4_mapped_v6` (verifying
    // `connect6` allows `::ffff:<host_ip>:<port>` when permitted by IPv4 policy, while still
    // executing zero `BPF_PROG_LOAD` calls and atomically swapping the inner map ID).
    let mut rules1 = BTreeMap::new();
    rules1.insert("svc_exact".to_string(), true);
    rules1.insert("svc_lpm".to_string(), false);
    let custom1 = vec![
        format!("udp://{host_ip}:{port_udp}"),
        format!("{host_ip}:{port_v4_mapped_v6}"),
    ];
    guard
        .runtime
        .update_network_rules(&id, &rules1, &custom1)
        .await
        .unwrap();

    assert_eq!(
        bpf_prog_load_syscall_count(),
        prog_loads_before_spawn,
        "update_network_rules must perform ZERO BPF_PROG_LOAD syscalls"
    );
    let (v4_map_id_1, v6_map_id_1) = GlobalCgroupEbpfManager::global()
        .lookup_sandbox_inner_map_ids(&guard.cgroup_parent, container_cgroup_id)
        .unwrap();
    assert_ne!(
        v4_map_id_1, v4_map_id_0,
        "update_network_rules must atomically swap inner IPv4 map in HASH_OF_MAPS"
    );
    assert_ne!(
        v6_map_id_1, v6_map_id_0,
        "update_network_rules must atomically swap inner IPv6 map in HASH_OF_MAPS"
    );

    let r1 = rpc_exec(&guard.runtime, &id, &spawned.aether_endpoint, &probe_py).await;
    assert_eq!(r1.exit_code, 0);
    assert!(
        r1.stdout.contains("EXACT=OK:EXACT_HASH_OK"),
        "got: {}",
        r1.stdout
    );
    assert!(r1.stdout.contains("LPM=ERR:1"), "got: {}", r1.stdout);
    assert!(r1.stdout.contains("BLOCKED=ERR:1"), "got: {}", r1.stdout);
    assert!(
        r1.stdout.contains("V4MAP=OK:V4_MAPPED_V6_OK"),
        "got: {}",
        r1.stdout
    );
    assert!(r1.stdout.contains("UDP=OK:UDP_PING"), "got: {}", r1.stdout);

    // Stage 2: atomic hot map swap revoking `svc_exact`, UDP, and `port_v4_mapped_v6` while enabling
    // `svc_lpm` (`/24`) and specific IPv6 `[2606:4700:4700::1111]:443`.
    let mut rules2 = BTreeMap::new();
    rules2.insert("svc_exact".to_string(), false);
    rules2.insert("svc_lpm".to_string(), true);
    guard
        .runtime
        .update_network_rules(
            &id,
            &rules2,
            &["[2606:4700:4700::1111]:443".to_string()],
        )
        .await
        .unwrap();

    let r2 = rpc_exec(&guard.runtime, &id, &spawned.aether_endpoint, &probe_py).await;
    assert_eq!(r2.exit_code, 0);
    assert!(
        r2.stdout.contains("EXACT=ERR:1"),
        "revoked rule must immediately return EPERM (1), got: {}",
        r2.stdout
    );
    assert!(
        r2.stdout.contains("LPM=OK:CIDR_LPM_OK"),
        "got: {}",
        r2.stdout
    );
    assert!(r2.stdout.contains("BLOCKED=ERR:1"), "got: {}", r2.stdout);
    assert!(
        r2.stdout.contains("V4MAP=ERR:1"),
        "revoked IPv4-mapped IPv6 rule must immediately return EPERM (1), got: {}",
        r2.stdout
    );
    assert!(r2.stdout.contains("UDP=ERR:1"), "got: {}", r2.stdout);

    // Verify pure IPv6 `connect6` allows `[2606:4700:4700::1111]:443` (proceeding past BPF to
    // ENETUNREACH=101 since sandbox has no global v6 route) while blocking `:80` with EPERM=1.
    let v6_rule_probe = r#"python3 - <<'PY'
import socket
for port in (443, 80):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setblocking(False)
    try:
        s.connect(("2606:4700:4700::1111", port))
        print(f"V6_{port}=CONNECTED")
    except OSError as e:
        print(f"V6_{port}=ERR:{e.errno}")
    finally:
        s.close()
PY"#;
    let rv6 = rpc_exec(&guard.runtime, &id, &spawned.aether_endpoint, v6_rule_probe).await;
    assert_eq!(rv6.exit_code, 0, "stderr: {}", rv6.stderr);
    assert!(
        rv6.stdout.lines().any(|l| l.trim() == "V6_80=ERR:1"),
        "disallowed IPv6 port 80 must fail with EPERM (1), got: {}",
        rv6.stdout
    );
    assert!(
        !rv6.stdout.lines().any(|l| l.trim() == "V6_443=ERR:1"),
        "allowed IPv6 [2606:4700:4700::1111]:443 must pass connect6 BPF without EPERM (got ENETUNREACH=101), got: {}",
        rv6.stdout
    );

    // Stage 3: under `custom_network_allowlist = ["0.0.0.0/0", "::/0"]` with no host private override,
    // verify `connect4` and `connect6` block IPv4 IMDS/sibling/RFC1918/CGNAT, IPv6 link-local/ULA/IMDS,
    // and IPv4-mapped IPv6 (`::ffff:169.254.169.254`, `::ffff:10.0.0.1`, `::ffff:10.233.99.2`).
    guard
        .runtime
        .service_registry()
        .clear_allowed_private_cidrs();
    guard
        .runtime
        .update_network_rules(
            &id,
            &BTreeMap::new(),
            &["0.0.0.0/0".to_string(), "::/0".to_string()],
        )
        .await
        .unwrap();

    let ssrf_probe_py = r#"python3 - <<'PY'
import socket

v4_targets = [
    ("IMDS", "169.254.169.254", 80),
    ("SIBLING", "10.233.99.2", 8080),
    ("RFC1918_10", "10.0.0.1", 443),
    ("RFC1918_172", "172.16.0.1", 80),
    ("RFC1918_192", "192.168.1.1", 80),
    ("CGNAT_IMDS", "100.100.100.200", 80),
]
for label, ip, port in v4_targets:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setblocking(False)
    try:
        s.connect((ip, port))
        print(f"{label}=UNEXPECTED_OK")
    except OSError as e:
        print(f"{label}=ERR:{e.errno}")
    finally:
        s.close()

v6_targets = [
    ("V6_LINK_LOCAL", "fe80::1", 80),
    ("V6_AWS_IMDS", "fd00:ec2::254", 80),
    ("V6_ULA", "fd12:3456::1", 443),
    ("V6_NAT64_IMDS", "64:ff9b::a9fe:a9fe", 80),
    ("V4MAP_IMDS", "::ffff:169.254.169.254", 80),
    ("V4MAP_RFC1918", "::ffff:10.0.0.1", 443),
    ("V4MAP_SIBLING", "::ffff:10.233.99.2", 8080),
]
for label, ip6, port in v6_targets:
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setblocking(False)
    try:
        s.connect((ip6, port))
        print(f"{label}=UNEXPECTED_OK")
    except OSError as e:
        print(f"{label}=ERR:{e.errno}")
    finally:
        s.close()
PY"#;
    let r3 = rpc_exec(&guard.runtime, &id, &spawned.aether_endpoint, ssrf_probe_py).await;
    assert_eq!(r3.exit_code, 0, "stderr: {}", r3.stderr);
    for label in [
        "IMDS",
        "SIBLING",
        "RFC1918_10",
        "RFC1918_172",
        "RFC1918_192",
        "CGNAT_IMDS",
        "V6_LINK_LOCAL",
        "V6_AWS_IMDS",
        "V6_ULA",
        "V6_NAT64_IMDS",
        "V4MAP_IMDS",
        "V4MAP_RFC1918",
        "V4MAP_SIBLING",
    ] {
        let expect = format!("{label}=ERR:1");
        assert!(
            r3.stdout.contains(&expect),
            "expected kernel eBPF EPERM ({expect}) under 0.0.0.0/0 + ::/0, got:\n{}",
            r3.stdout
        );
    }

    // Verify unrestricted cgroup leaf (`cgroup_id` absent from outer `HASH_OF_MAPS`) returns `1`
    // (allow) on non-loopback IPv4 + IPv6 while inheriting the parent cgroup's global `connect4` & `connect6`.
    let mgr = CgroupManager::new(&guard.cgroup_parent).unwrap();
    let unres_leaf = mgr
        .create_leaf(
            "unrestricted-cgroup-check",
            &CgroupLimits {
                memory_limit_mb: 64,
                cpu_cores_limit: 1,
                cpu_millicores: None,
                pids_max: 32,
                qos_class: QoSClass::BE,
            },
        )
        .unwrap();
    let unres_fw = CgroupEbpfFirewall::attach_unrestricted(&unres_leaf).unwrap();
    let unres_cg_id = unres_leaf.cgroup_id().unwrap();
    assert_eq!(
        GlobalCgroupEbpfManager::global()
            .lookup_sandbox_inner_map_ids(&guard.cgroup_parent, unres_cg_id)
            .unwrap(),
        (None, None)
    );
    assert_eq!(
        bpf_prog_load_syscall_count(),
        prog_loads_before_spawn,
        "attach_unrestricted on existing parent must execute ZERO BPF_PROG_LOAD syscalls"
    );

    let unres_listener = std::net::TcpListener::bind((host_ip, 0)).unwrap();
    let unres_port = unres_listener.local_addr().unwrap().port();
    let mapped_host_v6 = host_ip.to_ipv6_mapped();

    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let my_pid = unsafe { libc::getpid() as u32 };
        unres_leaf.attach_pid(my_pid).unwrap();
        let ok4 = std::net::TcpStream::connect((host_ip, unres_port)).is_ok();
        let ok6 = std::net::TcpStream::connect((mapped_host_v6, port_v4_mapped_v6)).is_ok();
        let code = if ok4 && ok6 { 0 } else { 2 };
        unsafe { libc::_exit(code) };
    }
    let mut st: libc::c_int = 0;
    unsafe {
        libc::waitpid(pid, &mut st, 0);
    }
    assert!(
        libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
        "process in unrestricted leaf (absent from HASH_OF_MAPS) must be allowed to connect"
    );
    drop(unres_listener);
    drop(unres_fw);
    unres_leaf.kill_and_remove(None).unwrap();

    guard.runtime.stop(&id).await.unwrap();
    assert!(
        !cg_leaf.path().exists(),
        "cgroup leaf must be removed on stop()"
    );
    assert_eq!(
        GlobalCgroupEbpfManager::global()
            .lookup_sandbox_inner_map_ids(&guard.cgroup_parent, container_cgroup_id)
            .unwrap(),
        (None, None),
        "stop() must delete cgroup_id from outer IPv4 and IPv6 HASH_OF_MAPS"
    );
}

#[test]
fn dynamic_domain_resolution_and_zero_apparmor_clutter_after_drop() {
    let reg = ServiceEndpointRegistry::default();
    let pypi_domains = reg.service_domains("pypi");
    assert!(pypi_domains.iter().any(|d| d.domain == "pypi.org"));
    assert!(pypi_domains
        .iter()
        .any(|d| d.domain == "files.pythonhosted.org"));
    assert!(pypi_domains
        .iter()
        .any(|d| d.domain == "mirrors.ustc.edu.cn"));

    reg.register_service_with_domains(
        "local_test_svc",
        vec![EndpointRule::tcp("10.123.0.0/16", 8080)],
        vec![DomainEndpointSpec::tcp("localhost", 8080)],
    );
    let resolved = reg.get_service("local_test_svc").unwrap();
    assert!(resolved.contains(&EndpointRule::tcp("10.123.0.0/16", 8080)));
    assert!(resolved.contains(&EndpointRule::tcp("127.0.0.1/32", 8080)));

    let local_entries = parse_allowlist_entries("http://localhost:9000/api").unwrap();
    assert_eq!(
        local_entries,
        vec![EndpointRule {
            cidr: "127.0.0.1".into(),
            port: Some(9000),
            proto: IpProto::Tcp,
        }]
    );

    if !reg
        .resolve_domain_ipv4("mirrors.ustc.edu.cn", 443)
        .is_empty()
    {
        let mirror_entries =
            parse_allowlist_entries("https://mirrors.ustc.edu.cn/pypi/simple").unwrap();
        assert!(!mirror_entries.is_empty());
        assert!(mirror_entries
            .iter()
            .all(|e| e.port == Some(443) && e.proto == IpProto::Tcp));
    }

    let rc_before = stratabox_sandbox::AppArmorProfileLease::active_refcount();
    {
        let rt = TestRuntimeGuard::new_sec(false);
        assert!(is_apparmor_profile_loaded(STRATABOX_APPARMOR_PROFILE_NAME));
        assert!(stratabox_sandbox::AppArmorProfileLease::active_refcount() > rc_before);
        drop(rt);
    }
    if stratabox_sandbox::AppArmorProfileLease::active_refcount() == 0 {
        assert!(
            !is_apparmor_profile_loaded(STRATABOX_APPARMOR_PROFILE_NAME),
            "AppArmor profile '{STRATABOX_APPARMOR_PROFILE_NAME}' must be unloaded when refcount == 0"
        );
    }

    let temp_prof_name = format!("stratabox_hygiene_check_{}", Uuid::new_v4().simple());
    let temp_prof_text = render_stratabox_apparmor_profile(&temp_prof_name, true);
    load_apparmor_profile_text(&temp_prof_text).unwrap();
    assert!(is_apparmor_profile_loaded(&temp_prof_name));
    unload_apparmor_profile_text(&temp_prof_text).unwrap();
    assert!(!is_apparmor_profile_loaded(&temp_prof_name));
}
