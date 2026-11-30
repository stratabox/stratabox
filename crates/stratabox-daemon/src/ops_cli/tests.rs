mod ssh_e2e;

use super::*;
use crate::layer_cli::LayerKindArg;
use stratabox_control::DEFAULT_ROOT_TOKEN;
use stratabox_proto::models::{
    BackendKind, EdgeHeartbeatSnapshot, FleetSnapshot, LayerKind, OciRuntimeConfig,
    SandboxGroupCount,
};

#[test]
fn cli_help_uses_friendly_bin_name_for_short_and_daemon_binaries() {
    let short_help = build_cli_command("stratabox").render_help().to_string();
    assert!(short_help.contains("Usage: stratabox [OPTIONS] <COMMAND>"));
    assert!(short_help.contains("--log-format"));
    assert!(short_help.contains("STRATABOX_LOG_FORMAT"));
    assert!(short_help.contains("doctor"));
    assert!(short_help.contains("fleet"));
    assert!(short_help.contains("exec"));
    assert!(short_help.contains("layer"));
    assert!(short_help.contains("ps"));
    assert!(short_help.contains("rm"));

    let daemon_help = build_cli_command("stratabox-daemon")
        .render_help()
        .to_string();
    assert!(daemon_help.contains("Usage: stratabox-daemon [OPTIONS] <COMMAND>"));
    assert!(daemon_help.contains("--log-format"));
    assert!(daemon_help.contains("cluster"));
}

#[test]
fn log_format_flag_parses_globally_and_emits_valid_json_lines() {
    let default_cli = parse_cli_from("stratabox", ["stratabox", "doctor"]).unwrap();
    assert_eq!(default_cli.log_format, LogFormat::Text);

    let before_cli = parse_cli_from(
        "stratabox",
        ["stratabox", "--log-format", "json", "control"],
    )
    .unwrap();
    assert_eq!(before_cli.log_format, LogFormat::Json);

    let after_cli = parse_cli_from(
        "stratabox-daemon",
        ["stratabox-daemon", "edge", "--log-format", "json"],
    )
    .unwrap();
    assert_eq!(after_cli.log_format, LogFormat::Json);

    let text_cli = parse_cli_from(
        "stratabox-daemon",
        ["stratabox-daemon", "--log-format", "text", "cluster"],
    )
    .unwrap();
    assert_eq!(text_cli.log_format, LogFormat::Text);

    assert!(parse_cli_from("stratabox", ["stratabox", "--log-format", "xml", "doctor"]).is_err());

    #[derive(Clone, Default)]
    struct SharedBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    struct BufWriterGuard(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for BufWriterGuard {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuf {
        type Writer = BufWriterGuard;
        fn make_writer(&'a self) -> Self::Writer {
            BufWriterGuard(self.0.clone())
        }
    }

    let buf = SharedBuf::default();
    let sub = build_tracing_subscriber(
        tracing_subscriber::EnvFilter::new("info"),
        LogFormat::Json,
        buf.clone(),
    );
    tracing::subscriber::with_default(sub, || {
        let span = tracing::info_span!("control_req", route = "/v1/sandboxes");
        let _entered = span.enter();
        tracing::info!(edge_id = "edge-01", status = 200u16, "sandbox created");
        tracing::debug!("filtered out by info level");
    });

    let raw = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "expected exactly 1 JSON log line, got:\n{raw}"
    );
    let parsed: serde_json::Value =
        serde_json::from_str(lines[0]).expect("JSON log line must be valid JSON");
    assert!(parsed.get("timestamp").and_then(|v| v.as_str()).is_some());
    assert_eq!(parsed["level"], "INFO");
    assert!(parsed.get("target").and_then(|v| v.as_str()).is_some());
    assert_eq!(parsed["fields"]["message"], "sandbox created");
    assert_eq!(parsed["fields"]["edge_id"], "edge-01");
    assert_eq!(parsed["fields"]["status"], 200);
    assert_eq!(parsed["span"]["name"], "control_req");
    assert_eq!(parsed["span"]["route"], "/v1/sandboxes");
}

#[test]
fn cli_parses_fleet_status_alias_layer_ls_rm_exec_and_doctor() {
    let cli_status = parse_cli_from("stratabox", ["stratabox", "status", "--json"]).unwrap();
    match cli_status.command {
        Commands::Fleet {
            endpoint,
            token,
            json,
        } => {
            assert_eq!(endpoint, "http://127.0.0.1:18080");
            assert_eq!(token, DEFAULT_ROOT_TOKEN);
            assert!(json);
        }
        other => panic!("expected Fleet, got {other:?}"),
    }

    let cli_ls = parse_cli_from(
        "stratabox",
        [
            "stratabox",
            "layer",
            "ls",
            "--kind",
            "workspace",
            "--prefix",
            "ws/",
        ],
    )
    .unwrap();
    match cli_ls.command {
        Commands::Layer {
            subcommand:
                LayerCommand::Ls {
                    endpoint,
                    token,
                    kind,
                    prefix,
                    json,
                },
        } => {
            assert_eq!(endpoint, "http://127.0.0.1:18080");
            assert_eq!(token, DEFAULT_ROOT_TOKEN);
            assert!(matches!(kind, Some(LayerKindArg::Workspace)));
            assert_eq!(prefix.as_deref(), Some("ws/"));
            assert!(!json);
        }
        other => panic!("expected Layer::Ls, got {other:?}"),
    }

    let cli_rm = parse_cli_from(
        "stratabox",
        [
            "stratabox",
            "layer",
            "rm",
            "-f",
            "ws/repo-a:v1",
            "ws/repo-b:v2",
        ],
    )
    .unwrap();
    match cli_rm.command {
        Commands::Layer {
            subcommand:
                LayerCommand::Rm {
                    force,
                    endpoint,
                    layer_ids,
                    ..
                },
        } => {
            assert!(force);
            assert_eq!(endpoint, "http://127.0.0.1:18080");
            assert_eq!(layer_ids, vec!["ws/repo-a:v1", "ws/repo-b:v2"]);
        }
        other => panic!("expected Layer::Rm, got {other:?}"),
    }

    let cli_exec = parse_cli_from(
        "stratabox",
        [
            "stratabox",
            "exec",
            "stratabox-edge-01-ctr-deadbeef",
            "--cwd",
            "/workspace",
            "--user",
            "nobody",
            "--timeout-secs",
            "45",
            "--env",
            "FOO=bar",
            "--",
            "python3",
            "-c",
            "print('hello world')",
        ],
    )
    .unwrap();
    match cli_exec.command {
        Commands::Exec {
            sandbox_id,
            cwd,
            user,
            timeout_secs,
            env_vars,
            endpoint,
            cmd,
            ..
        } => {
            assert_eq!(sandbox_id, "stratabox-edge-01-ctr-deadbeef");
            assert_eq!(cwd.as_deref(), Some("/workspace"));
            assert_eq!(user.as_deref(), Some("nobody"));
            assert_eq!(timeout_secs, 45);
            assert_eq!(env_vars, vec!["FOO=bar"]);
            assert_eq!(endpoint, "http://127.0.0.1:18080");
            assert_eq!(
                join_exec_command(&cmd),
                "python3 -c 'print('\\''hello world'\\'')'"
            );
        }
        other => panic!("expected Exec, got {other:?}"),
    }

    assert_eq!(
        join_exec_command(&["echo hi && uname -s".to_string()]),
        "echo hi && uname -s"
    );

    let cli_doc = parse_cli_from("stratabox", ["stratabox", "doctor", "--json"]).unwrap();
    assert!(matches!(cli_doc.command, Commands::Doctor { json: true }));
}

#[test]
fn render_fleet_dashboard_formats_health_memory_reclaim_fncall_and_tags() {
    let snap = FleetSnapshot {
        version: 7,
        timestamp_ms: 1_700_000_000_000,
        edges: vec![
            EdgeHeartbeatSnapshot {
                edge_id: "edge-01".into(),
                healthy: true,
                endpoint: "http://127.0.0.1:19001".into(),
                is_cloud: false,
                supported_backends: vec![
                    BackendKind::FnCall,
                    BackendKind::Container,
                    BackendKind::MicroVm,
                ],
                hardware_tags: vec!["cpu".into(), "kvm".into()],
                cached_layers: vec!["base:default".into()],
                cached_snapshots: vec![],
                cpu_utilization: 0.25,
                cpu_cores_total: 16,
                memory_used_mb: 8192,
                memory_total_mb: 65536,
                active_sandboxes: 10,
                max_sandboxes: 64,
                counts_by_group: vec![SandboxGroupCount {
                    backend: BackendKind::FnCall,
                    edge_id: "edge-01".into(),
                    project_id: "root".into(),
                    task_id: None,
                    count: 2,
                }],
                timestamp_ms: 1_700_000_000_000,
                paused_sandboxes: 4,
                auto_pause_count: 12,
                auto_resume_count: 10,
                reclaimed_bytes_total: 512 * 1024 * 1024,
                paused_gib_hours_saved: 1.25,
                fncall_warm_pool: 4,
                fncall_warm_hits: 128,
                fncall_invocations: 130,
                host_resources: None,
            },
            EdgeHeartbeatSnapshot {
                edge_id: "edge-cloud".into(),
                healthy: false,
                endpoint: "http://10.0.0.2:19002".into(),
                is_cloud: true,
                supported_backends: vec![BackendKind::Container],
                hardware_tags: vec![],
                cached_layers: vec![],
                cached_snapshots: vec![],
                cpu_utilization: 0.0,
                cpu_cores_total: 8,
                memory_used_mb: 0,
                memory_total_mb: 16384,
                active_sandboxes: 0,
                max_sandboxes: 32,
                counts_by_group: vec![],
                timestamp_ms: 1_700_000_000_000,
                paused_sandboxes: 0,
                auto_pause_count: 0,
                auto_resume_count: 0,
                reclaimed_bytes_total: 0,
                paused_gib_hours_saved: 0.0,
                fncall_warm_pool: 0,
                fncall_warm_hits: 0,
                fncall_invocations: 0,
                host_resources: None,
            },
        ],
        on_prem_utilization: 0.156,
        total_paused_sandboxes: 4,
        total_auto_pause_count: 12,
        total_auto_resume_count: 10,
        total_reclaimed_bytes: 512 * 1024 * 1024,
        total_paused_gib_hours_saved: 1.25,
        total_fncall_warm_hits: 128,
        total_fncall_invocations: 130,
    };

    let from_snap = FleetDashboardPayload::from(snap.clone());
    let wire_json = serde_json::to_vec(&snap).unwrap();
    let from_wire: FleetDashboardPayload = serde_json::from_slice(&wire_json).unwrap();

    for payload in [&from_snap, &from_wire] {
        let rendered = render_fleet_dashboard(payload);
        assert!(rendered.contains("1/2 edges healthy"));
        assert!(rendered.contains("6 running / 4 paused / 96 max"));
        assert!(rendered.contains("512.0 MB"));
        assert!(rendered.contains("FnCall: 128/130 warm hits"));
        assert!(rendered.contains("edge-01"));
        assert!(rendered.contains("HEALTHY"));
        assert!(rendered.contains("UNHEALTHY"));
        assert!(rendered.contains("8192/65536 (12.5%)"));
        assert!(rendered.contains("6/4/64"));
        assert!(rendered.contains("pool=4 hits=128/130"));
        assert!(rendered.contains("fncall,container,microvm"));
        assert!(rendered.contains("cpu,kvm"));
        assert!(rendered.contains("cloud"));
    }
}

#[test]
fn render_layers_table_and_path_encoding() {
    let now_ms = 1_700_000_120_000;
    let items = vec![
        LayerListItem {
            layer_id: "base:default".into(),
            kind: LayerKind::Base,
            size_bytes: 25 * 1024 * 1024,
            sha256: "abc".into(),
            edge_ids: vec!["edge-01".into(), "edge-02".into()],
            oci_config: None,
            format: None,
            created_at_ms: None,
        },
        LayerListItem {
            layer_id: "ws/swe-demo:v1".into(),
            kind: LayerKind::Workspace,
            size_bytes: 512 * 1024,
            sha256: "def".into(),
            edge_ids: vec!["edge-01".into()],
            oci_config: Some(OciRuntimeConfig::default()),
            format: None,
            created_at_ms: Some(now_ms - 90_000),
        },
    ];

    let table = render_layers_table(&items, now_ms);
    assert!(table.contains("LAYER_ID"));
    assert!(table.contains("KIND"));
    assert!(table.contains("SIZE"));
    assert!(table.contains("FORMAT"));
    assert!(table.contains("CREATED"));
    assert!(table.contains("base:default"));
    assert!(table.contains("25.0 MiB"));
    assert!(table.contains("erofs+oci"));
    assert!(table.contains("1m30s ago"));
    assert!(table.contains("edge-01,edge-02"));

    assert_eq!(encode_layer_id_path("ws/my-repo:v1"), "ws/my-repo:v1");
    assert_eq!(encode_layer_id_path("ws/a b?c#d"), "ws/a%20b%3Fc%23d");
}

#[test]
fn normalize_exit_code_never_masks_nonzero_as_zero() {
    assert_eq!(normalize_exit_code(0), 0);
    assert_eq!(normalize_exit_code(1), 1);
    assert_eq!(normalize_exit_code(42), 42);
    assert_eq!(normalize_exit_code(256), 1);
    assert_eq!(normalize_exit_code(-9), 137);
}

#[test]
fn cli_parses_ssh_and_sandbox_ssh_flags_and_validates_combinations() {
    let help = build_cli_command("stratabox").render_help().to_string();
    assert!(help.contains("ssh"));

    let cli_top = parse_cli_from(
        "stratabox",
        [
            "stratabox",
            "ssh",
            "stratabox-edge-01-ctr-deadbeef",
            "-t",
            "--cols",
            "132",
            "--rows",
            "43",
            "--cwd",
            "/workspace",
            "-u",
            "nobody",
            "--endpoint",
            "http://127.0.0.1:19001",
            "--token",
            "tok-ssh",
            "--",
            "stty",
            "size",
        ],
    )
    .unwrap();
    match cli_top.command {
        Commands::Ssh(args) => {
            args.validate().unwrap();
            assert_eq!(args.sandbox_id, "stratabox-edge-01-ctr-deadbeef");
            assert!(args.force_tty);
            assert!(!args.no_tty);
            assert!(args.effective_pty(false));
            assert_eq!(args.cols, Some(132));
            assert_eq!(args.rows, Some(43));
            assert_eq!(args.cwd.as_deref(), Some("/workspace"));
            assert_eq!(args.user.as_deref(), Some("nobody"));
            assert_eq!(args.endpoint, "http://127.0.0.1:19001");
            assert_eq!(args.token, "tok-ssh");
            assert_eq!(args.cmd, vec!["stty", "size"]);
        }
        other => panic!("expected Commands::Ssh, got {other:?}"),
    }

    let cli_sub = parse_cli_from(
        "stratabox",
        [
            "stratabox",
            "sandbox",
            "ssh",
            "stratabox-edge-01-uvm-9999",
            "-T",
            "echo",
            "hello",
        ],
    )
    .unwrap();
    match cli_sub.command {
        Commands::Sandbox {
            subcommand: SandboxSubcommand::Ssh(args),
        } => {
            args.validate().unwrap();
            assert_eq!(args.sandbox_id, "stratabox-edge-01-uvm-9999");
            assert!(args.no_tty);
            assert!(!args.effective_pty(true));
            assert_eq!(args.cmd, vec!["echo", "hello"]);
        }
        other => panic!("expected Commands::Sandbox(Ssh), got {other:?}"),
    }

    for bad_argv in [
        vec!["stratabox", "ssh", "stratabox-edge-01-ctr-1", "-t", "-T"],
        vec!["stratabox", "ssh", "stratabox-edge-01-ctr-1", "--cols", "0"],
        vec!["stratabox", "ssh", "stratabox-edge-01-ctr-1", "--rows", "0"],
    ] {
        let parsed = parse_cli_from("stratabox", bad_argv).unwrap();
        let Commands::Ssh(a) = parsed.command else {
            panic!("expected Ssh");
        };
        assert!(a.validate().is_err());
    }
}
