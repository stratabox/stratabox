//! Bootstrap helpers for `stratabox-daemon`: locating `stratabox-agent`, detecting host DNS, and
//! building a self-contained `base:default` EROFS rootfs layer (`mkfs.erofs --chunksize=262144 --ovlfs-strip=0`).

mod agent_build;
mod agent_locator;
mod dns;
mod rootfs_builder;

pub use agent_locator::{
    discover_existing_agent_binary, ensure_static_agent_binary, gnu_agent_target_for_arch,
    locate_agent_binary, locate_static_shell_binary, stage_protected_static_shell,
    static_agent_cargo_cmd_for_arch, static_agent_target_for_arch, STATIC_AGENT_BUILD_HINT,
    STATIC_AGENT_CARGO_CMD, STATIC_AGENT_TARGET,
};
pub use dns::{detect_upstream_dns_servers, parse_non_loopback_dns_from_resolv_conf};
pub use rootfs_builder::{
    cleanup_process_bootstrap_cache, ensure_default_base_erofs, load_startup_oci_manifests,
    purge_stale_bootstrap_caches, register_default_base_layers,
};

#[cfg(test)]
mod tests {
    use super::agent_locator::{
        discover_existing_agent_binary_with_ctx, infer_cargo_target_root_from_exe_path,
        infer_release_profile_from_exe_path, is_trusted_binary_owner_for_euid,
        is_verified_static_elf, locate_agent_binary_with_ctx, resolve_workspace_root,
        AgentDiscoveryContext,
    };
    use super::*;
    use crate::fs_atomic::test_elf::{write_synthetic_dynamic_elf64, write_synthetic_static_elf64};
    use anyhow::bail;
    use std::fs;
    use std::net::IpAddr;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use tempfile::TempDir;

    fn empty_ctx() -> AgentDiscoveryContext {
        AgentDiscoveryContext {
            explicit: None,
            env_agent_bin: None,
            cargo_target_dir: None,
            current_exe: None,
            manifest_workspace_root: None,
            current_dir: None,
            well_known_static_paths: Vec::new(),
            well_known_dynamic_paths: Vec::new(),
        }
    }

    #[test]
    fn default_discovery_context_excludes_world_writable_tmp_paths_and_enforces_owner_safety() {
        let ctx = AgentDiscoveryContext::from_env(None);
        for p in ctx
            .well_known_static_paths
            .iter()
            .chain(ctx.well_known_dynamic_paths.iter())
        {
            let s = p.to_string_lossy();
            assert!(
                !s.starts_with("/tmp/") && !s.starts_with("/var/tmp/"),
                "well-known discovery paths must not include world-writable scratch path: {s}"
            );
        }

        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("stratabox-agent");
        write_synthetic_static_elf64(&bin);
        let file_uid = fs::metadata(&bin).unwrap().uid();

        // Trusted when owned by current euid (or root) and not world-writable.
        assert!(is_trusted_binary_owner_for_euid(&bin, file_uid));
        if file_uid != 0 {
            assert!(!is_trusted_binary_owner_for_euid(&bin, file_uid + 1));
        }

        // World-writable binaries (`0777`) are rejected even if owned by current euid.
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!is_trusted_binary_owner_for_euid(&bin, file_uid));

        // However, Cargo outputs inside `active_roots` built under `umask 0000` (`0777`) owned by
        // `geteuid()` are tightened to `0755` in-place so static musl builds still win.
        let target = tmp.path().join("target");
        let daemon_exe = target.join("release/stratabox-daemon");
        let dyn_sibling = target.join("release/stratabox-agent");
        let umask_musl = target.join(format!("{STATIC_AGENT_TARGET}/release/stratabox-agent"));
        write_synthetic_dynamic_elf64(&daemon_exe);
        write_synthetic_dynamic_elf64(&dyn_sibling);
        write_synthetic_static_elf64(&umask_musl);
        fs::set_permissions(&umask_musl, fs::Permissions::from_mode(0o777)).unwrap();

        let mut umask_ctx = empty_ctx();
        umask_ctx.current_exe = Some(daemon_exe);
        let picked = locate_agent_binary_with_ctx(&umask_ctx, |_, _| bail!("no rebuild"))
            .expect("select static musl binary after normalizing umask 0000 mode");
        assert_eq!(picked, umask_musl);
        assert_eq!(fs::metadata(&umask_musl).unwrap().mode() & 0o777, 0o755);
    }

    #[test]
    fn locate_agent_prefers_static_musl_over_dynamic_release_sibling() {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("target");
        let daemon_exe = target.join("release/stratabox-daemon");
        let dyn_release_agent = target.join("release/stratabox-agent");
        let dyn_debug_agent = target.join("debug/stratabox-agent");
        let static_musl_release =
            target.join(format!("{STATIC_AGENT_TARGET}/release/stratabox-agent"));
        let static_musl_debug =
            target.join(format!("{STATIC_AGENT_TARGET}/debug/stratabox-agent"));

        write_synthetic_dynamic_elf64(&daemon_exe);
        write_synthetic_dynamic_elf64(&dyn_release_agent);
        write_synthetic_dynamic_elf64(&dyn_debug_agent);
        write_synthetic_static_elf64(&static_musl_release);
        write_synthetic_static_elf64(&static_musl_debug);

        let mut ctx = empty_ctx();
        ctx.current_exe = Some(daemon_exe);
        ctx.manifest_workspace_root = Some(tmp.path().join("nonexistent-old-checkout"));

        let mut auto_build_called = false;
        let selected = locate_agent_binary_with_ctx(&ctx, |_, _| {
            auto_build_called = true;
            bail!("should not rebuild when pre-built static musl binary already exists")
        })
        .expect("select static musl agent");

        assert_eq!(selected, static_musl_release);
        assert!(is_verified_static_elf(&selected));
        assert!(
            !auto_build_called,
            "pre-built static musl release binary should be selected without invoking cargo"
        );
    }

    #[test]
    fn locate_agent_triggers_static_autobuild_instead_of_picking_dynamic_release_sibling() {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("target");
        let daemon_exe = target.join("release/stratabox-daemon");
        let dyn_release_agent = target.join("release/stratabox-agent");
        let expected_built = target.join(format!("{STATIC_AGENT_TARGET}/release/stratabox-agent"));

        write_synthetic_dynamic_elf64(&daemon_exe);
        write_synthetic_dynamic_elf64(&dyn_release_agent);

        let mut ctx = empty_ctx();
        ctx.current_exe = Some(daemon_exe);

        let mut seen_target: Option<PathBuf> = None;
        let mut seen_release: Option<bool> = None;
        let selected = locate_agent_binary_with_ctx(&ctx, |tr, rel| {
            seen_target = tr.map(Path::to_path_buf);
            seen_release = Some(rel);
            write_synthetic_static_elf64(&expected_built);
            Ok(expected_built.clone())
        })
        .expect("build static musl agent instead of selecting dynamic sibling");

        assert_eq!(seen_target.as_deref(), Some(target.as_path()));
        assert_eq!(
            seen_release,
            Some(true),
            "release daemon should request release static musl auto-build"
        );
        assert_eq!(selected, expected_built);
        assert!(is_verified_static_elf(&selected));
    }

    #[test]
    fn locate_agent_rejects_dynamic_or_non_elf_in_musl_dir_and_picks_verified_static() {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("target");
        let daemon_exe = target.join("release/stratabox-daemon");
        let dyn_sibling = target.join("release/stratabox-agent");
        let bogus_musl_release =
            target.join(format!("{STATIC_AGENT_TARGET}/release/stratabox-agent"));
        let static_musl_debug =
            target.join(format!("{STATIC_AGENT_TARGET}/debug/stratabox-agent"));

        write_synthetic_dynamic_elf64(&daemon_exe);
        write_synthetic_dynamic_elf64(&dyn_sibling);
        write_synthetic_dynamic_elf64(&bogus_musl_release);
        write_synthetic_static_elf64(&static_musl_debug);

        let mut ctx = empty_ctx();
        ctx.current_exe = Some(daemon_exe);

        let selected = locate_agent_binary_with_ctx(&ctx, |_, _| {
            bail!("auto_build should not be needed when musl/debug static binary exists")
        })
        .expect("skip dynamic musl/release and select verified static musl/debug");

        assert_eq!(selected, static_musl_debug);
        assert!(is_verified_static_elf(&selected));
    }

    #[test]
    fn locate_agent_prefers_well_known_static_over_dynamic_sibling_when_build_fails() {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("target");
        let daemon_exe = target.join("release/stratabox-daemon");
        let dyn_sibling = target.join("release/stratabox-agent");
        let system_static = tmp.path().join("usr/local/bin/stratabox-agent");

        write_synthetic_dynamic_elf64(&daemon_exe);
        write_synthetic_dynamic_elf64(&dyn_sibling);
        write_synthetic_static_elf64(&system_static);

        let mut ctx = empty_ctx();
        ctx.current_exe = Some(daemon_exe);
        ctx.well_known_static_paths = vec![system_static.clone()];

        let selected =
            locate_agent_binary_with_ctx(&ctx, |_, _| bail!("no cargo on stripped host"))
                .expect("select well-known static binary over dynamic sibling");

        assert_eq!(selected, system_static);
        assert!(is_verified_static_elf(&selected));
    }

    #[test]
    fn locate_agent_handles_packaged_release_bundle_sibling_static_vs_dynamic() {
        let tmp = TempDir::new().unwrap();
        let bundle_dir = tmp.path().join("dist/stratabox-v0.1.0-linux-x86_64");
        let daemon_exe = bundle_dir.join("stratabox-daemon");
        let sibling_agent = bundle_dir.join("stratabox-agent");
        let repo_target = tmp.path().join("repo/target");
        let repo_musl_agent =
            repo_target.join(format!("{STATIC_AGENT_TARGET}/release/stratabox-agent"));

        write_synthetic_dynamic_elf64(&daemon_exe);
        write_synthetic_static_elf64(&sibling_agent);
        write_synthetic_static_elf64(&repo_musl_agent);

        let mut ctx = empty_ctx();
        ctx.current_exe = Some(daemon_exe.clone());
        ctx.current_dir = Some(tmp.path().join("repo"));
        let selected =
            locate_agent_binary_with_ctx(&ctx, |_, _| bail!("no rebuild needed")).unwrap();
        assert_eq!(selected, sibling_agent);

        write_synthetic_dynamic_elf64(&sibling_agent);
        let selected2 =
            locate_agent_binary_with_ctx(&ctx, |_, _| bail!("no rebuild needed")).unwrap();
        assert_eq!(selected2, repo_musl_agent);
    }

    #[test]
    fn locate_agent_falls_back_to_dynamic_only_when_no_static_and_build_fails() {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("target");
        let daemon_exe = target.join("release/stratabox-daemon");
        let dyn_sibling = target.join("release/stratabox-agent");

        write_synthetic_dynamic_elf64(&daemon_exe);
        write_synthetic_dynamic_elf64(&dyn_sibling);

        let mut ctx = empty_ctx();
        ctx.current_exe = Some(daemon_exe);

        let selected = locate_agent_binary_with_ctx(&ctx, |_, _| bail!("cargo missing"))
            .expect("last-resort dynamic fallback should still succeed on stripped host");
        assert_eq!(selected, dyn_sibling);
        assert!(!is_verified_static_elf(&selected));
    }

    #[test]
    fn locate_agent_explicit_missing_errors_and_stale_env_falls_back_to_static() {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("target");
        let daemon_exe = target.join("release/stratabox-daemon");
        let static_musl = target.join(format!("{STATIC_AGENT_TARGET}/release/stratabox-agent"));
        write_synthetic_dynamic_elf64(&daemon_exe);
        write_synthetic_static_elf64(&static_musl);

        let mut ctx_explicit = empty_ctx();
        ctx_explicit.explicit = Some(tmp.path().join("does-not-exist"));
        assert!(locate_agent_binary_with_ctx(&ctx_explicit, |_, _| bail!("unused")).is_err());

        let mut ctx_env = empty_ctx();
        ctx_env.env_agent_bin = Some(tmp.path().join("old-path/stratabox-agent"));
        ctx_env.current_exe = Some(daemon_exe);
        let selected = locate_agent_binary_with_ctx(&ctx_env, |_, _| bail!("unused"))
            .expect("stale env should fall back to static musl");
        assert_eq!(selected, static_musl);

        let discovered = discover_existing_agent_binary_with_ctx(&ctx_env);
        assert_eq!(discovered.as_deref(), Some(static_musl.as_path()));
    }

    #[test]
    fn infer_cargo_target_root_and_relocated_workspace_resolution() {
        let cases = [
            ("/opt/stratabox/target/release/stratabox-daemon", "/opt/stratabox/target", true),
            ("/opt/stratabox/target/debug/stratabox-daemon", "/opt/stratabox/target", false),
            (
                "/opt/stratabox/target/x86_64-unknown-linux-gnu/release/stratabox-daemon",
                "/opt/stratabox/target",
                true,
            ),
            (
                "/opt/stratabox/target/debug/deps/oci_static_tests-abc123",
                "/opt/stratabox/target",
                false,
            ),
            (
                "/opt/stratabox/target/debug/build/stratabox-daemon/760f525e/out/stratabox_daemon-760f525e",
                "/opt/stratabox/target",
                false,
            ),
            (
                "/opt/stratabox/target/release/build/stratabox-daemon/760f525e/out/stratabox_daemon-760f525e",
                "/opt/stratabox/target",
                true,
            ),
        ];
        for (exe, expected_root, expected_release) in cases {
            let p = Path::new(exe);
            assert_eq!(
                infer_cargo_target_root_from_exe_path(p).as_deref(),
                Some(Path::new(expected_root)),
                "exe={exe}"
            );
            assert_eq!(
                infer_release_profile_from_exe_path(p),
                expected_release,
                "exe={exe}"
            );
        }
        assert_eq!(
            infer_cargo_target_root_from_exe_path(Path::new("/usr/local/bin/stratabox-daemon")),
            None
        );

        let tmp = TempDir::new().unwrap();
        let relocated_ws = tmp.path().join("moved/stratabox");
        fs::create_dir_all(relocated_ws.join("crates/stratabox-agent")).unwrap();
        fs::write(relocated_ws.join("Cargo.toml"), b"[workspace]\n").unwrap();
        fs::write(
            relocated_ws.join("crates/stratabox-agent/Cargo.toml"),
            b"[package]\nname = \"stratabox-agent\"\n",
        )
        .unwrap();
        let relocated_target = relocated_ws.join("target");
        let stale_manifest = tmp.path().join("old/agy/strata/crates/stratabox-daemon");

        assert_eq!(
            resolve_workspace_root(Some(&relocated_target), Some(&stale_manifest), None),
            Some(relocated_ws.clone())
        );
        let nested_cwd = relocated_ws.join("integrations/harbor");
        fs::create_dir_all(&nested_cwd).unwrap();
        let external_target = tmp.path().join("external-target-static-agent");
        assert_eq!(
            resolve_workspace_root(
                Some(&external_target),
                Some(&stale_manifest),
                Some(&nested_cwd),
            ),
            Some(relocated_ws)
        );
    }

    #[test]
    fn parse_non_loopback_dns_skips_stub_and_deduplicates() {
        let sample = "\
# systemd-resolved stub
nameserver 127.0.0.53
nameserver 127.0.0.1
nameserver 0.0.0.0
nameserver ::1
nameserver 219.141.136.10
nameserver 223.5.5.5
nameserver 219.141.136.10
search localdomain
";
        assert_eq!(
            parse_non_loopback_dns_from_resolv_conf(sample),
            vec!["219.141.136.10".to_string(), "223.5.5.5".to_string()]
        );

        let stub_only = "nameserver 127.0.0.53\noptions edns0 trust-ad\n";
        assert!(parse_non_loopback_dns_from_resolv_conf(stub_only).is_empty());
    }

    #[test]
    fn detect_upstream_dns_servers_returns_non_loopback() {
        let servers = detect_upstream_dns_servers();
        assert!(!servers.is_empty());
        for s in &servers {
            let ip: IpAddr = s.parse().expect("valid IP");
            assert!(!ip.is_loopback(), "loopback DNS server returned: {s}");
            assert!(!ip.is_unspecified(), "unspecified DNS server returned: {s}");
        }
    }

    #[test]
    fn aarch64_agent_locator_and_rootfs_multiarch_lib_resolution() {
        use super::agent_locator::{
            discover_existing_agent_binary_for_arch_with_ctx, locate_agent_binary_for_arch_with_ctx,
        };
        use super::rootfs_builder::{extra_shared_libs_for_arch, map_host_lib_to_stage_rel};
        use stratabox_proto::elf::{HostArch, EM_AARCH64, EM_X86_64};

        assert_eq!(
            static_agent_target_for_arch(HostArch::Aarch64),
            "aarch64-unknown-linux-musl"
        );
        assert_eq!(
            gnu_agent_target_for_arch(HostArch::Aarch64),
            "aarch64-unknown-linux-gnu"
        );
        assert!(static_agent_cargo_cmd_for_arch(HostArch::Aarch64)
            .contains("--target aarch64-unknown-linux-musl"));

        assert_eq!(
            map_host_lib_to_stage_rel(Path::new("/lib/aarch64-linux-gnu/libc.so.6")),
            Path::new("usr/lib/aarch64-linux-gnu/libc.so.6")
        );
        assert_eq!(
            map_host_lib_to_stage_rel(Path::new("/lib/ld-linux-aarch64.so.1")),
            Path::new("lib/ld-linux-aarch64.so.1")
        );
        let arm_libs = extra_shared_libs_for_arch(HostArch::Aarch64);
        assert!(arm_libs.contains(&"/usr/lib/aarch64-linux-gnu/libc.so.6"));
        assert!(arm_libs.contains(&"/usr/lib/aarch64-linux-gnu/libsqlite3.so.0"));
        assert!(arm_libs.contains(&"/lib/ld-linux-aarch64.so.1"));

        // Verify `locate_agent_binary_for_arch_with_ctx` picks `EM_AARCH64` binaries and skips `EM_X86_64`.
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("target");
        let x86_musl = target.join("x86_64-unknown-linux-musl/release/stratabox-agent");
        let arm_musl = target.join("aarch64-unknown-linux-musl/release/stratabox-agent");
        write_synthetic_static_elf64(&x86_musl);
        write_synthetic_static_elf64(&arm_musl);

        // Stamp explicit `e_machine` fields (`62` vs `183`) into the synthetic ELFs.
        let mut x86_bytes = fs::read(&x86_musl).unwrap();
        x86_bytes[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        fs::write(&x86_musl, &x86_bytes).unwrap();

        let mut arm_bytes = fs::read(&arm_musl).unwrap();
        arm_bytes[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        fs::write(&arm_musl, &arm_bytes).unwrap();

        let mut ctx = AgentDiscoveryContext::from_env_for_arch(HostArch::Aarch64, None);
        ctx.explicit = None;
        ctx.env_agent_bin = None;
        ctx.cargo_target_dir = Some(target.clone());
        ctx.current_exe = Some(target.join("aarch64-unknown-linux-gnu/release/stratabox-daemon"));
        ctx.manifest_workspace_root = None;
        ctx.current_dir = None;
        ctx.well_known_static_paths.clear();
        ctx.well_known_dynamic_paths.clear();

        let picked_arm =
            locate_agent_binary_for_arch_with_ctx(HostArch::Aarch64, &ctx, |_, _| bail!("unused"))
                .unwrap();
        assert_eq!(picked_arm, arm_musl);
        assert_eq!(
            discover_existing_agent_binary_for_arch_with_ctx(HostArch::Aarch64, &ctx).as_deref(),
            Some(arm_musl.as_path())
        );

        // Put `EM_X86_64` in `aarch64-unknown-linux-musl`: must be rejected on `HostArch::Aarch64`.
        fs::write(&arm_musl, &x86_bytes).unwrap();
        assert!(
            discover_existing_agent_binary_for_arch_with_ctx(HostArch::Aarch64, &ctx).is_none()
        );
    }
}
