//! Dynamic stage-aware container network firewall, localhost `HttpProxy` forwarding,
//! cold file-page eviction (`POSIX_FADV_DONTNEED` + `mincore`), and container cgroup v2
//! `cgroup.freeze` + `memory.reclaim` pause/resume integration tests.

mod common;

use common::{rpc_exec, TestRuntimeGuard};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, CreateSandboxRequest, ExecRequest, HttpProxyRequest};
use stratabox_proto::rpc::{
    read_rpc_response, write_rpc_request, AetherRpcRequest, AetherRpcResponse,
};
use stratabox_sandbox::{
    count_resident_file_bytes, reclaim_cold_file_pages, EndpointRule, SandboxRuntime,
    SandboxSpawnSpec,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use uuid::Uuid;

#[tokio::test]
async fn dynamic_stage_aware_nftables_firewall_and_localhost_http_proxy() {
    let guard = TestRuntimeGuard::new(256, true);
    let id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let (rootfs, runtime_dir) = guard.prepare_bare_rootfs(&id);

    // Spawn with default-deny egress, then bind mock registry listeners on the host veth IP.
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
        .unwrap();

    let veth = guard
        .runtime
        .container_veth_link(&id)
        .expect("veth link enabled");
    let host_ip = veth.host_ip;
    let guest_ip = veth.guest_ip;

    // Verify pure-Rust `NETLINK_ROUTE` configured `eth0` UP with `guest_ip/30` and default route via `host_ip`.
    let route_chk = rpc_exec(
        &guard.runtime,
        &id,
        &spawned.aether_endpoint,
        "cat /sys/class/net/eth0/operstate 2>/dev/null || true; cat /proc/net/route",
    )
    .await;
    assert_eq!(route_chk.exit_code, 0, "stderr: {}", route_chk.stderr);
    let expected_gw_hex = format!("{:08X}", u32::from_ne_bytes(host_ip.octets()));
    assert!(
        route_chk
            .stdout
            .lines()
            .any(|l| l.starts_with("eth0\t00000000\t") && l.contains(&expected_gw_hex)),
        "expected Netlink default route via {host_ip} ({expected_gw_hex}) on guest {guest_ip}, got:\n{}",
        route_chk.stdout
    );

    let pypi_listener = TcpListener::bind((host_ip, 0)).await.unwrap();
    let pypi_port = pypi_listener.local_addr().unwrap().port();
    let npm_listener = TcpListener::bind((host_ip, 0)).await.unwrap();
    let npm_port = npm_listener.local_addr().unwrap().port();
    let custom_listener = TcpListener::bind((host_ip, 0)).await.unwrap();
    let custom_port = custom_listener.local_addr().unwrap().port();

    for (listener, banner) in [
        (pypi_listener, b"PYPI_OK\n".as_slice()),
        (npm_listener, b"NPM_OK\n".as_slice()),
        (custom_listener, b"CUSTOM_OK\n".as_slice()),
    ] {
        let msg = banner.to_vec();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let _ = s.write_all(&msg).await;
                let _ = s.shutdown().await;
            }
        });
    }

    guard.runtime.service_registry().register_service(
        "pypi",
        vec![EndpointRule::tcp(format!("{host_ip}/32"), pypi_port)],
    );
    guard.runtime.service_registry().register_service(
        "npm",
        vec![EndpointRule::tcp(format!("{host_ip}/32"), npm_port)],
    );

    // Stage 1: enable `pypi: true`, `npm: false`.
    let mut stage1 = BTreeMap::new();
    stage1.insert("pypi".to_string(), true);
    stage1.insert("npm".to_string(), false);
    guard
        .runtime
        .update_network_rules(&id, &stage1, &[])
        .await
        .unwrap();

    let probe_script = format!(
        r#"python3 - <<'PY'
import socket
def check(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.5)
    try:
        s.connect(("{host_ip}", port))
        data = s.recv(32).decode().strip()
        s.close()
        return f"OK:{{data}}"
    except OSError:
        s.close()
        return "BLOCKED"

print("PYPI=" + check({pypi_port}))
print("NPM=" + check({npm_port}))
print("CUSTOM=" + check({custom_port}))
PY"#
    );

    let r1 = rpc_exec(&guard.runtime, &id, &spawned.aether_endpoint, &probe_script).await;
    assert_eq!(r1.exit_code, 0, "stderr: {}", r1.stderr);
    assert!(r1.stdout.contains("PYPI=OK:PYPI_OK"), "got: {}", r1.stdout);
    assert!(r1.stdout.contains("NPM=BLOCKED"), "got: {}", r1.stdout);
    assert!(r1.stdout.contains("CUSTOM=BLOCKED"), "got: {}", r1.stdout);

    // Stage 2: hot-update `pypi: false`, `npm: true`, plus custom allowlist entry.
    guard
        .runtime
        .service_registry()
        .allow_private_cidr(&format!("{host_ip}/32"))
        .unwrap();
    let mut stage2 = BTreeMap::new();
    stage2.insert("pypi".to_string(), false);
    stage2.insert("npm".to_string(), true);
    let custom_allow = vec![format!("{host_ip}:{custom_port}")];
    guard
        .runtime
        .update_network_rules(&id, &stage2, &custom_allow)
        .await
        .unwrap();

    let r2 = rpc_exec(&guard.runtime, &id, &spawned.aether_endpoint, &probe_script).await;
    assert_eq!(r2.exit_code, 0, "stderr: {}", r2.stderr);
    assert!(
        r2.stdout.contains("PYPI=BLOCKED"),
        "pypi should be blocked after stage transition, got: {}",
        r2.stdout
    );
    assert!(r2.stdout.contains("NPM=OK:NPM_OK"), "got: {}", r2.stdout);
    assert!(
        r2.stdout.contains("CUSTOM=OK:CUSTOM_OK"),
        "got: {}",
        r2.stdout
    );

    // Verify localhost `HttpProxy` inside sandbox `netns` succeeds while egress is restricted.
    let mut bg_stream = guard
        .runtime
        .connect_aether(&id, &spawned.aether_endpoint)
        .await
        .unwrap();
    write_rpc_request(
        &mut bg_stream,
        10,
        AetherRpcRequest::Exec(ExecRequest {
            cmd: "python3 -c 'import http.server, socketserver\nclass H(http.server.BaseHTTPRequestHandler):\n def do_GET(self):\n  self.send_response(200); self.end_headers(); self.wfile.write(b\"LOCAL_HTTP_OK\")\n def log_message(self,*a): pass\ns=socketserver.TCPServer((\"127.0.0.1\",18999),H)\ns.handle_request()'".into(),
            background: true,
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    let _ = read_rpc_response(&mut bg_stream).await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    write_rpc_request(
        &mut bg_stream,
        11,
        AetherRpcRequest::HttpProxy {
            session_id: None,
            req: HttpProxyRequest {
                method: "GET".into(),
                url: "http://127.0.0.1:18999/health".into(),
                headers: BTreeMap::new(),
                body_b64: None,
                timeout_ms: 3_000,
            },
        },
    )
    .await
    .unwrap();
    match read_rpc_response(&mut bg_stream)
        .await
        .unwrap()
        .unwrap()
        .response
    {
        AetherRpcResponse::HttpProxy(hp) => {
            assert_eq!(hp.status, 200);
            assert_eq!(hp.decode_body().unwrap(), b"LOCAL_HTTP_OK");
        }
        other => panic!("unexpected HttpProxy reply: {other:?}"),
    }
    drop(bg_stream);

    let host_ifname = veth.host_ifname.clone();
    guard.runtime.stop(&id).await.unwrap();
    assert!(
        !Path::new(&format!("/sys/class/net/{host_ifname}")).exists(),
        "host veth {host_ifname} must be removed on stop()"
    );
}

#[tokio::test]
async fn pause_resume_cgroup_freeze_memory_reclaim_and_cold_file_eviction() {
    // Part A: cold file-page reclamation (`POSIX_FADV_DONTNEED` + `mincore`) on non-tmpfs storage.
    struct ColdFileGuard(PathBuf);
    impl Drop for ColdFileGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    let cold_path = common::writable_non_tmpfs_dir().join(format!(
        "stratabox-cold-test-{}.bin",
        Uuid::new_v4().simple()
    ));
    let cold_guard = ColdFileGuard(cold_path.clone());
    let payload = vec![0xABu8; 4 * 1024 * 1024];
    fs::write(&cold_path, &payload).unwrap();
    let _ = fs::read(&cold_path).unwrap();
    let resident_before = count_resident_file_bytes(&cold_path).unwrap();
    assert!(
        resident_before >= 3 * 1024 * 1024,
        "expected >=3 MiB resident in page cache, got {resident_before}"
    );
    let evicted = reclaim_cold_file_pages(&cold_path).unwrap();
    let resident_after = count_resident_file_bytes(&cold_path).unwrap();
    drop(cold_guard);
    assert!(
        evicted >= 3 * 1024 * 1024,
        "expected >=3 MiB reclaimed from cold file pages, got {evicted}"
    );
    assert_eq!(resident_after, 0, "expected 0 resident bytes after reclaim");

    // Part B: container `pause()` (`cgroup.freeze` + `memory.reclaim`) and `resume()` (`MADV_WILLNEED`).
    let guard = TestRuntimeGuard::new(256, false);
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
        .unwrap();

    // Allocate 16 MiB of dirty anonymous memory inside a background Python process in the sandbox.
    let mut stream = guard
        .runtime
        .connect_aether(&id, &spawned.aether_endpoint)
        .await
        .unwrap();
    write_rpc_request(
        &mut stream,
        1,
        AetherRpcRequest::Exec(ExecRequest {
            cmd: "python3 -c 'import time\nbuf = bytearray(b\"X\" * (16 * 1024 * 1024))\nopen(\"/tmp/ready\", \"w\").write(str(len(buf)))\ntime.sleep(30)'".into(),
            background: true,
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    let _ = read_rpc_response(&mut stream).await.unwrap().unwrap();
    drop(stream);

    for _ in 0..50 {
        let chk = rpc_exec(
            &guard.runtime,
            &id,
            &spawned.aether_endpoint,
            "cat /tmp/ready 2>/dev/null || true",
        )
        .await;
        if chk.stdout.trim() == "16777216" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let cgroup_path = spawned.cgroup_path.as_ref().unwrap();
    let mem_before_pause: u64 = fs::read_to_string(cgroup_path.join("memory.current"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(mem_before_pause >= 8 * 1024 * 1024);

    let pause_metrics = guard.runtime.pause(&id).await.unwrap();
    assert_eq!(
        fs::read_to_string(cgroup_path.join("cgroup.freeze"))
            .unwrap()
            .trim(),
        "1"
    );
    assert!(
        pause_metrics.reclaimed_bytes > 0,
        "expected positive reclaimed_bytes on pause(), got 0"
    );
    assert_eq!(
        pause_metrics.reclaimed_bytes, pause_metrics.cgroup_reclaimed_bytes,
        "reclaimed_bytes must equal cgroup_reclaimed_bytes"
    );
    assert!(
        pause_metrics.reclaimed_bytes < 64 * 1024 * 1024,
        "expected cgroup reclaimed_bytes < 64 MiB, got {}",
        pause_metrics.reclaimed_bytes
    );
    assert!(
        pause_metrics.advised_vma_bytes >= pause_metrics.cgroup_reclaimed_bytes,
        "expected advised_vma_bytes ({}) >= cgroup_reclaimed_bytes ({})",
        pause_metrics.advised_vma_bytes,
        pause_metrics.cgroup_reclaimed_bytes
    );

    let resume_metrics = guard.runtime.resume(&id).await.unwrap();
    assert_eq!(
        fs::read_to_string(cgroup_path.join("cgroup.freeze"))
            .unwrap()
            .trim(),
        "0"
    );
    let _ = resume_metrics.prefetched_bytes;

    let post = rpc_exec(
        &guard.runtime,
        &id,
        &spawned.aether_endpoint,
        "cat /tmp/ready && echo RESUMED_OK",
    )
    .await;
    assert_eq!(post.exit_code, 0);
    assert!(post.stdout.contains("RESUMED_OK"));

    guard.runtime.stop(&id).await.unwrap();
}
