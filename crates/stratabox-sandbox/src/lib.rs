//! Linux sandbox execution runtime implementing [`SandboxRuntime`] across all four
//! StrataBox backends (`FnCall`, `Container`, `MicroVm`, and `FullVm`) on `x86_64` and `aarch64`.

mod agent_bin;
pub mod cgroup;
pub(crate) mod common;
pub mod container;
pub mod firecracker;
pub mod fncall;
pub mod jailer;
pub mod network;
pub mod qos;
pub mod reclaim;
mod runtime;
pub mod seccomp;
#[cfg(test)]
mod tests;
pub mod uffd;
pub mod vm;

pub use agent_bin::{
    gnu_agent_target_triple_for_arch, is_elf_compatible_with_arch, is_static_elf_binary,
    is_static_elf_binary_for_arch, static_agent_target_triple_for_arch, HostArch,
    STATIC_AGENT_TARGET_TRIPLE,
};
pub use cgroup::{
    CgroupLeaf, CgroupLimits, CgroupManager, CGROUP_OWNER_LOCK_DIR, DEFAULT_CGROUP_PARENT,
    DEFAULT_PIDS_MAX,
};
pub use container::{
    bind_unix_listener_any_path, clamp_sandbox_pids_max, connect_unix_stream_any_path,
    create_init_dirs_in_rootfs, is_blocked_container_tenant_env_key, sanitize_container_tenant_env,
    sanitize_init_dir, sanitize_init_dirs, MIN_SAFE_PIDS_MAX,
};
pub use firecracker::{
    build_firecracker_initramfs, clone_firecracker_from_remote_chunks,
    clone_firecracker_from_snapshot, connect_firecracker_aether, connect_firecracker_vsock_uds,
    connect_firecracker_vsock_uds_with_timeout, manifest_to_snapshot_info, FirecrackerInstance,
    FirecrackerSnapshotConfig, DEFAULT_FC_VSOCK_CONNECT_TIMEOUT, DEFAULT_FIRECRACKER_BIN,
    DEFAULT_FIRECRACKER_KERNEL, DEFAULT_MAX_DIFF_CHAIN_DEPTH, FIRECRACKER_GUEST_CID,
};
pub use fncall::{
    build_sccache_env_vars, clamp_fncall_pids_max, compute_compile_cache_key,
    default_host_sccache_binary, discover_nvidia_driver_files_in_dirs,
    discover_rust_toolchain_sysroot, install_compiler_wrapper_shims,
    is_blocked_fncall_tenant_env_key, parse_cacheable_compile_command,
    parse_nvidia_smi_list_output, probe_nvidia_driver_files, probe_nvidia_gpu_inventory,
    resolve_host_compiler_binary, sanitize_fncall_tenant_env, CompilerCacheConfig,
    CompilerCachePool, CompilerCacheStats, DirectCompileResult, DiscoveredMigSlice,
    DiscoveredNvidiaDriverFiles, DiscoveredNvidiaGpu, FnCallPool, GpuAllocationLease,
    GpuDeviceAllocator, GpuHardwareInventory, ParsedCompileCommand,
    DEFAULT_COMPILE_CACHE_MAX_BYTES, DEFAULT_FNCALL_SLOT_PIDS_MAX, IN_SLOT_CCACHE_BIN_DIR,
    IN_SLOT_COMPILE_CACHE_DIR,
};
pub use jailer::{
    default_firecracker_jailer_path, generation_jail_id, inspect_process_jail_security,
    is_effective_root, sanitize_jail_id, FirecrackerJailerConfig, JailSecurityStatus,
    JailedSandboxRoot, JailerMode, StagedFile, StagedSnapshotPaths, StagingMethod,
    ThreadSecurityStatus, DEFAULT_FIRECRACKER_JAILER_BIN, DEFAULT_JAILER_CGROUP_VERSION,
    DEFAULT_JAILER_CHROOT_BASE_DIR, DEFAULT_JAILER_GID, DEFAULT_JAILER_NOFILE_LIMIT,
    DEFAULT_JAILER_UID, MAX_JAIL_ID_LEN,
};
pub use network::{
    apply_nftables_host, apply_nftables_in_netns, build_cgroup_sock_addr_ebpf,
    compile_ebpf_firewall_plan, compile_endpoint_rules, compile_endpoint_rules_with_dns,
    compile_firewall_policy, ensure_host_nat_table, is_imds_link_local_ipv4, is_protected_cidr,
    is_protected_ipv4, is_sibling_sandbox_ipv4, parse_allowlist_entries, parse_allowlist_entry,
    query_cgroup_attached_bpf_prog_ids, render_nftables_ruleset, render_nftables_ruleset_with_dns,
    render_resolv_conf, render_vm_tap_nftables_ruleset, resolve_default_dns_servers,
    CgroupEbpfFirewall, CompiledFirewallPolicy, DomainEndpointSpec, EbpfFirewallPlan, EbpfInsn,
    EndpointRule, IpProto, SandboxTapLink, SandboxVethLink, ServiceEndpointRegistry,
    ALLOW_PRIVATE_EGRESS_CIDRS_ENV, BPF_CGROUP_INET4_CONNECT, BPF_CGROUP_UDP4_SENDMSG,
    PROTECTED_DENY_CIDRS_V4,
};
pub use qos::{
    apply_qos_benchmark_mode_current, apply_qos_to_process, create_core_sched_cookie,
    get_core_sched_cookie, get_scheduler_policy, set_sched_idle, set_sched_other,
    share_core_sched_cookie_to, CoreSchedScope, QoSBenchmarkMode, PR_SCHED_CORE,
    PR_SCHED_CORE_CREATE, PR_SCHED_CORE_GET, PR_SCHED_CORE_SHARE_FROM, PR_SCHED_CORE_SHARE_TO,
};
pub use reclaim::{
    collect_process_vmas, count_resident_file_bytes, pause_container_cgroup,
    reclaim_cold_file_pages, reclaim_mapped_pages, resume_container_cgroup, SavedProcessVmas,
};
pub use runtime::LinuxSandboxRuntime;
pub use seccomp::{
    apparmor_is_available, apply_container_seccomp_current, apply_landlock_rules_current,
    build_container_seccomp_bpf, build_seccomp_filter_for_arch, detect_landlock_abi_version,
    emulate_seccomp_bpf, is_apparmor_profile_loaded, load_apparmor_profile_text,
    locate_apparmor_parser, render_stratabox_apparmor_profile, unload_apparmor_profile_text,
    AppArmorProfileLease, LandlockPathRule, SeccompArch, AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64,
    DENIED_SYSCALLS_AARCH64, DENIED_SYSCALLS_X86_64, DROPPED_CAPABILITIES, EXTRA_MASKED_ETC_PATHS,
    EXTRA_MASKED_PROC_PATHS, EXTRA_MASKED_SYS_PATHS, LANDLOCK_ALL_FS_V8, LANDLOCK_DEV_DIR_RIGHTS,
    LANDLOCK_PROC_DIR_RIGHTS, LANDLOCK_RO_DATA_DIR_RIGHTS, LANDLOCK_RO_EXEC_DIR_RIGHTS,
    LANDLOCK_RW_WORKSPACE_RIGHTS, LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET, LANDLOCK_SCOPE_SIGNAL,
    SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, STRATABOX_APPARMOR_PROFILE_NAME,
};
pub use stratabox_proto::traits::{
    AetherEndpoint, BoxedAetherStream, MountedRootfs, PauseMetrics, ResumeMetrics, SandboxRuntime,
    SandboxSpawnSpec, SpawnedSandbox, UffdTelemetry,
};
pub use uffd::{
    clone_disk_cow, clone_file_cow_sparse, export_disk_to_chunk_manifest,
    export_sparse_file_to_blob, materialize_sparse_file_from_chunks, measure_sparse_mem_file,
    merge_diff_into_base, probe_uffd_support, validate_snapshot_id, DiffSnapshotChain,
    GuestRegionUffdMapping, MergeStats, RemoteChunkedBacking, RemoteSnapshotBackend,
    S3SnapshotClient, SnapshotTemplateManifest, SnapshotTemplateStore, SparseExtent,
    SparseExtentMap, SparseMemStats, UffdBacking, UffdCapability, UffdMetrics, UffdMetricsSnapshot,
    UffdServer, UffdServerConfig, UffdTelemetryAggregator, SNAPSHOT_KIND_DIFF, SNAPSHOT_KIND_FULL,
};
pub use vm::{
    build_qemu_cli_args_for_arch, build_qemu_machine_arg, build_vm_initramfs,
    build_vm_initrd_with_overlay, build_vm_initrd_with_overlay_and_init_dirs,
    build_vm_sandbox_overlay_cpio, build_vm_sandbox_overlay_cpio_with_init_dirs,
    connect_vsock_aether, default_qemu_binary_path, default_qemu_binary_path_for_arch,
    detect_guest_kernel_release, detect_qemu_arch, inspect_and_prepare_fullvm_disk,
    inspect_and_prepare_fullvm_disk_with_allowlist, load_guest_kernel_modules,
    parse_kernel_release_from_image, parse_kernel_release_from_modules_txt,
    parse_module_vermagic_release, parse_vm_image_allowlist_dirs_from_env,
    parse_vm_image_allowlist_dirs_str, qemu_serial_console, render_guest_init_script,
    resolve_guest_kernel_release, resolve_ldd_dependencies, validate_fullvm_disk_image_path,
    CpioInitramfsBuilder, DetectedVmDiskImage, QemuCliInput, VsockStream, DEFAULT_GUEST_VSOCK_PORT,
    VM_IMAGE_ALLOWLIST_DIRS_ENV,
};

#[cfg(test)]
use agent_bin::resolve_agent_binary_with_ctx;
#[cfg(test)]
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Default Firecracker kernel command line for `arch`.
///
/// On `aarch64`, omits x86-only `i8042.noaux` / `8250.nr_uarts=1` flags and prepends `keep_bootcon`
/// (`keep_bootcon console=ttyS0 reboot=k panic=1 pci=off ...`).
pub const fn default_firecracker_boot_args_for_arch(arch: HostArch) -> &'static str {
    match arch {
        HostArch::X86_64 => {
            "console=ttyS0 reboot=k panic=1 pci=off i8042.noaux 8250.nr_uarts=1 quiet loglevel=0 nokaslr kho=off rdinit=/init"
        }
        HostArch::Aarch64 => {
            "keep_bootcon console=ttyS0 reboot=k panic=1 pci=off quiet loglevel=0 nokaslr kho=off rdinit=/init"
        }
    }
}

/// Resolve the base Firecracker kernel command line for `arch`, stripping any x86-only
/// `i8042.*` or `8250.nr_uarts=*` tokens when `arch == HostArch::Aarch64`.
pub fn resolve_firecracker_base_boot_args_for_arch(
    arch: HostArch,
    boot_args_override: Option<&str>,
) -> String {
    match boot_args_override {
        None => default_firecracker_boot_args_for_arch(arch).to_string(),
        Some(raw) if arch == HostArch::Aarch64 => raw
            .split_whitespace()
            .filter(|tok| !tok.starts_with("i8042.") && !tok.starts_with("8250.nr_uarts="))
            .collect::<Vec<_>>()
            .join(" "),
        Some(raw) => raw.to_string(),
    }
}

/// Configuration for [`LinuxSandboxRuntime`].
#[derive(Debug, Clone)]
pub struct SandboxRuntimeConfig {
    /// Edge identifier stamped onto `FnCallInvokeResponse`.
    pub edge_id: String,
    /// Optional explicit path to the `stratabox-agent` binary (auto-discovered if `None`).
    pub agent_binary_path: Option<PathBuf>,
    /// Parent cgroup v2 directory (default `/sys/fs/cgroup/stratabox`).
    pub cgroup_parent: PathBuf,
    /// Default `pids.max` per container sandbox (default `512`).
    pub default_pids_max: u32,
    /// `/dev/shm` `tmpfs` size cap in MiB per container sandbox (default `64`).
    pub shm_size_mb: u64,
    /// Provision a host-to-sandbox `/30` `veth` link on container spawn.
    pub enable_container_veth: bool,
    /// Logical service to CIDR/port mapping registry (`pypi`, `npm`, etc.) for `nftables`.
    pub service_registry: ServiceEndpointRegistry,
    /// Number of pre-warmed `FnCall` worker slots.
    pub fncall_pool_size: usize,
    /// Number of persistent warm Python 3 worker processes inside the `FnCall` pool.
    pub warm_python_workers: usize,
    /// Path to `firecracker` binary for `BackendKind::MicroVm` (default `/usr/local/bin/firecracker`).
    pub firecracker_binary_path: PathBuf,
    /// Path to uncompressed `vmlinux` / `Image` (or `bzImage`) kernel for Firecracker `MicroVm`s.
    pub firecracker_kernel_path: PathBuf,
    /// Optional custom kernel cmdline for Firecracker `MicroVm`s.
    pub firecracker_boot_args: Option<String>,
    /// Firecracker `jailer` privilege-drop and chroot isolation configuration (default `Auto`).
    pub firecracker_jailer: FirecrackerJailerConfig,
    /// Firecracker incremental `Diff` snapshot, UFFD lazy restore, and template store settings.
    pub firecracker_snapshots: FirecrackerSnapshotConfig,
    /// Path to QEMU system binary (`/usr/bin/qemu-system-x86_64` or `/usr/bin/qemu-system-aarch64`).
    pub qemu_binary_path: PathBuf,
    /// Path to host kernel image booted inside QEMU/KVM `FullVm` guests.
    pub vm_kernel_path: PathBuf,
    /// Default KVM VM boot timeout in milliseconds.
    pub vm_boot_timeout_ms: u64,
}

impl Default for SandboxRuntimeConfig {
    fn default() -> Self {
        Self {
            edge_id: "edge-local".to_string(),
            agent_binary_path: None,
            cgroup_parent: PathBuf::from(DEFAULT_CGROUP_PARENT),
            default_pids_max: DEFAULT_PIDS_MAX,
            shm_size_mb: 64,
            enable_container_veth: true,
            service_registry: ServiceEndpointRegistry::default(),
            fncall_pool_size: 4,
            warm_python_workers: 2,
            firecracker_binary_path: PathBuf::from(DEFAULT_FIRECRACKER_BIN),
            firecracker_kernel_path: default_firecracker_kernel_path(),
            firecracker_boot_args: None,
            firecracker_jailer: FirecrackerJailerConfig::default(),
            firecracker_snapshots: FirecrackerSnapshotConfig::default(),
            qemu_binary_path: default_qemu_binary_path(),
            vm_kernel_path: default_vm_kernel_path(),
            vm_boot_timeout_ms: 30_000,
        }
    }
}

pub fn default_firecracker_kernel_path() -> PathBuf {
    if let Ok(env_k) = std::env::var("STRATABOX_FIRECRACKER_KERNEL") {
        let p = PathBuf::from(env_k);
        if p.is_file() {
            return p;
        }
    }
    let fc_vmlinux = PathBuf::from(DEFAULT_FIRECRACKER_KERNEL);
    if fc_vmlinux.is_file() {
        return fc_vmlinux;
    }
    if let Ok(cwd) = std::env::current_dir() {
        for anc in cwd.ancestors() {
            let cand = anc.join(DEFAULT_FIRECRACKER_KERNEL);
            if cand.is_file() {
                return cand;
            }
        }
    }
    if let Some(ws_root) = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
    {
        let ws_fc = ws_root.join(DEFAULT_FIRECRACKER_KERNEL);
        if ws_fc.is_file() {
            return ws_fc;
        }
    }
    let sys_fc = PathBuf::from("/var/lib/stratabox/firecracker/vmlinux");
    if sys_fc.is_file() {
        return sys_fc;
    }
    default_vm_kernel_path()
}

fn default_vm_kernel_path() -> PathBuf {
    if let Ok(env_kernel) = std::env::var("STRATABOX_VM_KERNEL") {
        let trimmed = env_kernel.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return p;
            }
        }
    }
    if let Ok(raw_rel) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
        let rel = raw_rel.trim();
        if !rel.is_empty() {
            for cand in [format!("/boot/vmlinuz-{rel}"), format!("/boot/Image-{rel}")] {
                let p = PathBuf::from(cand);
                if p.is_file() {
                    return p;
                }
            }
        }
    }
    for cand in [
        "/boot/vmlinuz-7.0.0-43-generic",
        "/boot/vmlinuz",
        "/boot/Image",
        "/var/lib/stratabox/vm/vmlinuz",
        "/var/tmp/osworld-vmm-cache/vmlinuz",
    ] {
        let p = PathBuf::from(cand);
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from("/boot/vmlinuz-7.0.0-43-generic")
}
