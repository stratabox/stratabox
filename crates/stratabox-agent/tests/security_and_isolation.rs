//! File-descriptor isolation (`--listen-fd` + `CLOSE_RANGE_CLOEXEC`), `PR_SET_DUMPABLE` hardening,
//! protected `/.stratabox/bin` shell precedence, and cgroup `pids.max` integration tests.

mod common;

use common::{
    agent_bin, rpc_call, uid_gid_mapped_in_userns, ChildProcessGuard, TempCgroupGuard,
};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use stratabox_agent::clear_cloexec;
use stratabox_proto::{
    read_rpc_response, write_rpc_request, AetherRpcRequest, AetherRpcResponse, ExecRequest,
};
use tokio::net::UnixStream;
use tokio::process::Command;

#[tokio::test]
async fn inherited_listen_fd_hides_sockets_from_user_commands_and_switches_user() {
    let host_dir = tempfile::tempdir().unwrap();
    let sock_path = host_dir.path().join("hidden-host-aether.sock");

    let std_listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
    let raw_fd = std_listener.as_raw_fd();

    let mut cmd = Command::new(agent_bin());
    cmd.arg("aether")
        .arg("--listen-fd")
        .arg(raw_fd.to_string())
        .arg("--reaper")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);

    // Clear `FD_CLOEXEC` only on `raw_fd` across `execve`, matching `stratabox-sandbox`.
    unsafe {
        cmd.pre_exec(move || clear_cloexec(raw_fd));
    }

    let child = cmd.spawn().unwrap();
    drop(std_listener);
    let _guard = ChildProcessGuard { child };

    let mut client = UnixStream::connect(&sock_path).await.unwrap();

    // Verify `FD_CLOEXEC` + `CLOSE_RANGE_CLOEXEC` ensures user commands inherit zero socket FDs.
    let fd_audit = rpc_call(
        &mut client,
        1,
        AetherRpcRequest::Exec(ExecRequest {
            session_id: "sec_audit".into(),
            cmd: "for f in /proc/self/fd/*; do readlink \"$f\" 2>/dev/null || true; done".into(),
            ..Default::default()
        }),
    )
    .await;
    match fd_audit {
        AetherRpcResponse::Exec(res) => {
            assert_eq!(res.exit_code, 0);
            assert!(
                !res.stdout.contains("socket:["),
                "user command inherited an internal socket FD: {}",
                res.stdout
            );
        }
        other => panic!("unexpected {other:?}"),
    }

    if unsafe { libc::geteuid() } == 0 && uid_gid_mapped_in_userns(65534, 65534) {
        let user_res = rpc_call(
            &mut client,
            2,
            AetherRpcRequest::Exec(ExecRequest {
                session_id: "sec_audit".into(),
                cmd: "printf '%s:%s' \"$(id -u)\" \"$(id -g)\"".into(),
                user: Some("nobody".into()),
                ..Default::default()
            }),
        )
        .await;
        match user_res {
            AetherRpcResponse::Exec(res) => {
                assert_eq!(res.exit_code, 0);
                assert_eq!(res.stdout, "65534:65534");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    let ack = rpc_call(&mut client, 3, AetherRpcRequest::Shutdown).await;
    assert!(matches!(ack, AetherRpcResponse::ShutdownAck));
}

#[tokio::test]
async fn stratabox_init_user_env_dumpable_hardening_and_protected_shell_priority() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }

    let tmp = tempfile::tempdir().unwrap();

    if uid_gid_mapped_in_userns(65534, 65534) {
        let sock_path = tmp.path().join("init-user-aether.sock");

        let child = Command::new(agent_bin())
            .arg("aether")
            .arg("--unix-socket")
            .arg(&sock_path)
            .env("STRATABOX_INIT_USER", "nobody")
            .env("HOME", "/root")
            .env("USER", "root")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap();
        let aether_pid = child.id().unwrap();
        let _guard = ChildProcessGuard { child };

        let mut client = loop {
            if let Ok(s) = UnixStream::connect(&sock_path).await {
                break s;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };

        let r1 = rpc_call(
            &mut client,
            1,
            AetherRpcRequest::Exec(ExecRequest {
                session_id: "nobody_sess".into(),
                cmd: "test -r /proc/self/fd && printf '%s|%s|%s' \"$(id -u)\" \"$USER\" \"$HOME\" && export HOME=/tmp/custom_home".into(),
                ..Default::default()
            }),
        )
        .await;
        match r1 {
            AetherRpcResponse::Exec(res) => {
                assert_eq!(res.exit_code, 0);
                let parts: Vec<&str> = res.stdout.split('|').collect();
                assert_eq!(parts[0], "65534");
                assert_eq!(parts[1], "nobody");
                assert_ne!(parts[2], "/root");
            }
            other => panic!("unexpected {other:?}"),
        }

        let r2 = rpc_call(
            &mut client,
            2,
            AetherRpcRequest::Exec(ExecRequest {
                session_id: "nobody_sess".into(),
                cmd: "printf '%s' \"$HOME\"".into(),
                ..Default::default()
            }),
        )
        .await;
        match r2 {
            AetherRpcResponse::Exec(res) => {
                assert_eq!(res.exit_code, 0);
                assert_eq!(res.stdout, "/tmp/custom_home");
            }
            other => panic!("unexpected {other:?}"),
        }

        // Verify `PR_SET_DUMPABLE = 0` prevents a `uid=0` process lacking `CAP_SYS_PTRACE`
        // from dereferencing `/proc/<aether_pid>/fd/0`.
        let ptrace_probe = Command::new("setpriv")
            .arg("--inh-caps=-all")
            .arg("--ambient-caps=-all")
            .arg("--bounding-set=-sys_ptrace")
            .arg("--")
            .arg("readlink")
            .arg(format!("/proc/{aether_pid}/fd/0"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .expect("run setpriv readlink probe");
        assert!(
            !ptrace_probe.success(),
            "uid=0 process without CAP_SYS_PTRACE must not dereference /proc/<aether_pid>/fd/0 when dumpable=0"
        );

        let _ = rpc_call(&mut client, 3, AetherRpcRequest::Shutdown).await;
    }

    let can_mount_ns = std::process::Command::new("unshare")
        .args(["-m", "--propagation", "private", "true"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !can_mount_ns {
        return;
    }

    // Verify `/.stratabox/bin/bash` protected shell priority inside an isolated private mount
    // namespace with `overlayfs` + `chroot` when `/bin/bash` is replaced.
    let ns_sock = tmp.path().join("protected-shell.sock");
    let std_listener = std::os::unix::net::UnixListener::bind(&ns_sock).unwrap();
    let raw_fd = std_listener.as_raw_fd();

    let upper = tmp.path().join("ovl_upper");
    let work = tmp.path().join("ovl_work");
    let merged = tmp.path().join("ovl_merged");
    std::fs::create_dir_all(&upper).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&merged).unwrap();

    let mut ns_cmd = Command::new("unshare");
    ns_cmd
        .arg("-m")
        .arg("--propagation")
        .arg("private")
        .arg("/bin/sh")
        .arg("-c")
        .arg(format!(
            "mount -t overlay overlay -o 'lowerdir=/,upperdir={},workdir={}' '{}' && \
             mkdir -p '{}/.stratabox/bin' && \
             cp /bin/bash '{}/.stratabox/bin/bash' && \
             cp '{}' '{}/.stratabox/bin/stratabox-agent' && \
             chmod 0755 '{}/.stratabox/bin/bash' '{}/.stratabox/bin/stratabox-agent' && \
             rm -f '{}/bin/bash' && \
             printf '#!/bin/sh\\necho HIJACKED_BASH\\nexit 99\\n' > '{}/bin/bash' && \
             chmod +x '{}/bin/bash' && \
             mount --bind /proc '{}/proc' && \
             mount --bind /dev '{}/dev' && \
             exec chroot '{}' /.stratabox/bin/stratabox-agent aether --listen-fd {raw_fd}",
            upper.display(),
            work.display(),
            merged.display(),
            merged.display(),
            merged.display(),
            agent_bin().display(),
            merged.display(),
            merged.display(),
            merged.display(),
            merged.display(),
            merged.display(),
            merged.display(),
            merged.display(),
            merged.display(),
            merged.display(),
        ))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);

    unsafe {
        ns_cmd.pre_exec(move || clear_cloexec(raw_fd));
    }

    let ns_child = ns_cmd.spawn().unwrap();
    drop(std_listener);
    let _ns_guard = ChildProcessGuard { child: ns_child };

    let mut ns_client = UnixStream::connect(&ns_sock).await.unwrap();

    for attempt in 0..40 {
        if let Ok(()) = write_rpc_request(&mut ns_client, 90 + attempt, AetherRpcRequest::Ping).await
        {
            if let Ok(Some(resp)) = read_rpc_response(&mut ns_client).await {
                if matches!(resp.response, AetherRpcResponse::Pong { .. }) {
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
        if let Ok(s) = UnixStream::connect(&ns_sock).await {
            ns_client = s;
        }
    }

    let hijack_check = rpc_call(
        &mut ns_client,
        1,
        AetherRpcRequest::Exec(ExecRequest {
            session_id: "clean_shell".into(),
            cmd: "printf 'SAFE_SHELL_OK:%s' \"$(head -n 1 /bin/bash)\"".into(),
            ..Default::default()
        }),
    )
    .await;
    match hijack_check {
        AetherRpcResponse::Exec(res) => {
            assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
            assert_eq!(res.stdout, "SAFE_SHELL_OK:#!/bin/sh");
        }
        other => panic!("unexpected {other:?}"),
    }

    let _ = rpc_call(&mut ns_client, 2, AetherRpcRequest::Shutdown).await;
}

#[tokio::test]
async fn tight_cgroup_pids_max_28_runs_multi_session_and_never_deadlocks() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let cg_root = PathBuf::from("/sys/fs/cgroup");
    if !cg_root.join("cgroup.controllers").exists() {
        return;
    }

    let parent = cg_root.join(format!("agent-cg-{}", uuid::Uuid::new_v4().simple()));
    if std::fs::create_dir(&parent).is_err() {
        return;
    }
    let _ = std::fs::write(parent.join("cgroup.subtree_control"), "+pids");

    let leaf = parent.join("leaf");
    if std::fs::create_dir(&leaf).is_err() {
        let _ = std::fs::remove_dir(&parent);
        return;
    }
    let cg_guard = TempCgroupGuard {
        parent: parent.clone(),
        leaf: leaf.clone(),
    };

    std::fs::write(leaf.join("pids.max"), "28").unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("tight-pids.sock");

    let c_procs =
        std::ffi::CString::new(leaf.join("cgroup.procs").to_string_lossy().as_bytes()).unwrap();
    let mut cmd = Command::new(agent_bin());
    cmd.arg("aether")
        .arg("--unix-socket")
        .arg(&sock_path)
        .arg("--reaper")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);

    unsafe {
        cmd.pre_exec(move || {
            let fd = libc::open(c_procs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let b = b"0\n";
            let rc = libc::write(fd, b.as_ptr().cast(), b.len());
            libc::close(fd);
            if rc < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let child = cmd.spawn().unwrap();
    let _proc_guard = ChildProcessGuard { child };

    let mut client = loop {
        if let Ok(s) = UnixStream::connect(&sock_path).await {
            break s;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };

    // Run 3 distinct `chronus` sessions inside `pids.max = 28` using compact Tokio runtimes.
    for (idx, sid) in ["s1", "s2", "s3"].iter().enumerate() {
        let resp = tokio::time::timeout(
            Duration::from_secs(3),
            rpc_call(
                &mut client,
                (idx + 1) as u64,
                AetherRpcRequest::Exec(ExecRequest {
                    session_id: (*sid).into(),
                    cmd: format!("printf 'ok:{sid}'"),
                    timeout_ms: 1500,
                    ..Default::default()
                }),
            ),
        )
        .await
        .expect("Exec inside pids.max=28 must not hang");

        match resp {
            AetherRpcResponse::Exec(r) => {
                assert_eq!(r.exit_code, 0);
                assert_eq!(r.stdout, format!("ok:{sid}"));
            }
            other => panic!("expected Exec ok under pids.max=28, got {other:?}"),
        }
    }

    // Clamp `pids.max` to `pids.current` so spawning a 4th session hits `EAGAIN` during startup
    // and fails fast instead of deadlocking.
    let curr_pids = std::fs::read_to_string(leaf.join("pids.current"))
        .unwrap_or_else(|_| "8".into())
        .trim()
        .to_string();
    std::fs::write(leaf.join("pids.max"), &curr_pids).unwrap();

    let saturated_resp = tokio::time::timeout(
        Duration::from_secs(3),
        rpc_call(
            &mut client,
            99,
            AetherRpcRequest::Exec(ExecRequest {
                session_id: "s4_overflow".into(),
                cmd: "echo should_fail_cleanly".into(),
                timeout_ms: 600,
                ..Default::default()
            }),
        ),
    )
    .await
    .expect("saturated pids.max must fail fast, never hang");

    assert!(
        matches!(saturated_resp, AetherRpcResponse::Error(_)),
        "expected clean Error when pids.max is saturated, got {saturated_resp:?}"
    );

    let _ = rpc_call(&mut client, 100, AetherRpcRequest::Shutdown).await;
    drop(_proc_guard);
    drop(cg_guard);
}
