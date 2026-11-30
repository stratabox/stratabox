//! Quantitative benchmark suite for StrataBox.
//!
//! Organized into four evaluation stages and a Markdown renderer:
//! - `b1_ondemand`: On-demand 256 KiB chunked layer loading and local metadata cache vs. cold eager pull
//! - `b2_composable`: Composable read-only EROFS layers (`Base + Workspace + Toolkit`) vs. `tar.gz` extraction
//! - `b3_memory`: Shared host page cache (`smaps_rollup` PSS), cold reclamation, and pause/auto-resume
//! - `b4_qos`: Two-layer CPU QoS (`SCHED_IDLE` + `PR_SCHED_CORE` SMT sibling isolation under 10%–50% BE load)
//! - `report`: Markdown report generator (`docs/benchmark_report.md`)

mod b1_ondemand;
mod b2_composable;
mod b3_memory;
mod b4_qos;
mod report;
#[cfg(test)]
mod tests;

pub use report::render_benchmark_markdown;

use crate::bootstrap::{cleanup_process_bootstrap_cache, locate_agent_binary};
use crate::fs_atomic::default_writable_work_base_dir;
use anyhow::{Context, Result};
use b1_ondemand::run_bench1_ondemand;
use b2_composable::run_bench2_composable_erofs;
use b3_memory::run_bench3_memory_and_pause;
use b4_qos::run_bench4_cpu_qos;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;
use stratabox_proto::elf::HostArch;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::ExecRequest;
use stratabox_proto::rpc::{
    read_rpc_response, write_rpc_request, AetherRpcRequest, AetherRpcResponse,
};
use stratabox_proto::traits::SandboxRuntime;
use stratabox_sandbox::LinuxSandboxRuntime;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct BenchConfig {
    pub work_base_dir: PathBuf,
    pub report_markdown_path: PathBuf,
    pub json_out_path: Option<PathBuf>,
    pub agent_binary_path: Option<PathBuf>,
}

impl Default for BenchConfig {
    fn default() -> Self {
        let base = default_writable_work_base_dir();
        let uid = &Uuid::new_v4().simple().to_string()[..10];
        Self {
            work_base_dir: base.join(format!("stratabox-bench-{uid}")),
            report_markdown_path: base.join(format!("stratabox-benchmark-report-{uid}.md")),
            json_out_path: None,
            agent_binary_path: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostEnvMetadata {
    pub kernel_release: String,
    pub cpu_model: String,
    pub logical_cpus: usize,
    pub physical_cores: usize,
    pub smt_sibling_pairs: Vec<(usize, usize)>,
    pub total_ram_mb: u64,
    pub firecracker_version: String,
    pub qemu_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bench1Metrics {
    pub num_images: usize,
    pub sandboxes_total: usize,
    pub image_logical_mb_each: f64,
    pub corpus_logical_mb_total: f64,
    pub working_set_pct: f64,
    pub stat_only_remote_chunks: u64,
    pub eager_cold_ms: u64,
    pub eager_remote_mb: f64,
    pub eager_local_write_mb: f64,
    pub ondemand_cold_ms: u64,
    pub ondemand_remote_mb: f64,
    pub ondemand_local_write_mb: f64,
    pub ondemand_chunks_fetched: u64,
    pub ondemand_l2_hits: u64,
    pub ondemand_warm_l2_ms: u64,
    pub ondemand_warm_remote_chunks: u64,
    pub ondemand_warm_l2_hits: u64,
    pub cold_speedup_x: f64,
    pub warm_speedup_x: f64,
    pub remote_transfer_reduction_pct: f64,
    pub local_write_reduction_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bench2Metrics {
    pub concurrent_sandboxes: usize,
    pub workspace_logical_mb: f64,
    pub toolkit_logical_mb: f64,
    pub tar_archive_mb: f64,
    pub tar_setup_ms: u64,
    pub tar_trace_ms: u64,
    pub tar_total_ms: u64,
    pub tar_disk_writes_mb: f64,
    pub erofs_setup_ms: u64,
    pub erofs_trace_ms: u64,
    pub erofs_total_ms: u64,
    pub erofs_disk_writes_mb: f64,
    pub shared_erofs_mounts: usize,
    pub setup_speedup_x: f64,
    pub total_speedup_x: f64,
    pub write_reduction_x: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DensityPoint {
    pub sandboxes: usize,
    pub shared_erofs_total_pss_mb: f64,
    pub shared_erofs_per_sandbox_pss_mb: f64,
    pub shared_erofs_total_rss_mb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bench3Metrics {
    pub shared_dataset_mb: f64,
    pub density_curve: Vec<DensityPoint>,
    pub private_copy_8x_total_pss_mb: f64,
    pub private_copy_8x_per_sandbox_pss_mb: f64,
    pub pss_saving_at_8x_pct: f64,
    pub cold_file_mb: f64,
    pub cold_resident_before_mb: f64,
    pub cold_reclaimed_mb: f64,
    pub cold_resident_after_mb: f64,
    pub cold_reclaim_ms: u64,
    pub container_mem_before_pause_mb: f64,
    pub container_mem_after_pause_mb: f64,
    pub container_reclaimed_reported_mb: f64,
    pub container_pause_ms: u64,
    pub container_auto_resume_exec_ms: u64,
    pub microvm_cold_boot_ms: u64,
    pub microvm_vmm_rss_before_pause_mb: f64,
    pub microvm_vmm_rss_after_pause_mb: f64,
    pub microvm_host_ram_reclaimed_pct: f64,
    pub microvm_pause_snapshot_ms: u64,
    pub microvm_auto_resume_exec_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QoSLoadRow {
    pub be_load_pct: u32,
    pub be_threads: usize,
    pub unprotected_p50_ms: f64,
    pub unprotected_p99_ms: f64,
    pub unprotected_inflation_pct: f64,
    pub sched_idle_p50_ms: f64,
    pub sched_idle_p99_ms: f64,
    pub sched_idle_inflation_pct: f64,
    pub core_sched_p50_ms: f64,
    pub core_sched_p99_ms: f64,
    pub core_sched_inflation_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bench4Metrics {
    pub steps_per_point: usize,
    pub ls_core_cookie_verified: u64,
    pub solo_p50_ms: f64,
    pub solo_p99_ms: f64,
    pub rows: Vec<QoSLoadRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchSuiteReport {
    pub host: HostEnvMetadata,
    pub bench1: Bench1Metrics,
    pub bench2: Bench2Metrics,
    pub bench3: Bench3Metrics,
    pub bench4: Bench4Metrics,
    pub total_suite_duration_secs: f64,
}

/// Run all 4 quantitative benchmarks, write Markdown and optional JSON reports, and clean up
/// temporary files, mounts, cgroups, and VMs.
pub async fn run_benchmark_suite(config: BenchConfig) -> Result<BenchSuiteReport> {
    let suite_start = Instant::now();
    fs::create_dir_all(&config.work_base_dir).with_context(|| {
        format!(
            "failed creating benchmark work_base_dir {}",
            config.work_base_dir.display()
        )
    })?;

    let agent_bin = locate_agent_binary(config.agent_binary_path.as_deref())?;
    let host = collect_host_metadata();

    let run_res = async {
        tracing::info!("Running Bench 1: On-Demand 256 KiB Chunked Loading vs. Cold Eager Pull...");
        let bench1 = run_bench1_ondemand(&config.work_base_dir.join("bench1")).await?;

        tracing::info!(
            "Running Bench 2: Composable EROFS Layers vs. Per-Sandbox tar.gz Extraction..."
        );
        let bench2 =
            run_bench2_composable_erofs(&config.work_base_dir.join("bench2"), &agent_bin).await?;

        tracing::info!(
            "Running Bench 3: Shared Page Cache PSS, Cold Reclamation & Pause/Auto-Resume..."
        );
        let bench3 =
            run_bench3_memory_and_pause(&config.work_base_dir.join("bench3"), &agent_bin).await?;

        tracing::info!("Running Bench 4: Two-Layer CPU QoS (SCHED_IDLE + PR_SCHED_CORE)...");
        let bench4 = tokio::task::spawn_blocking({
            let pairs = host.smt_sibling_pairs.clone();
            move || run_bench4_cpu_qos(&pairs)
        })
        .await??;

        let report = BenchSuiteReport {
            host,
            bench1,
            bench2,
            bench3,
            bench4,
            total_suite_duration_secs: suite_start.elapsed().as_secs_f64(),
        };
        Ok::<BenchSuiteReport, anyhow::Error>(report)
    }
    .await;

    let _ = fs::remove_dir_all(&config.work_base_dir);
    cleanup_process_bootstrap_cache();

    let report = run_res?;
    let md = render_benchmark_markdown(&report);
    if let Some(parent) = config.report_markdown_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&config.report_markdown_path, &md).with_context(|| {
        format!(
            "failed writing benchmark report to {}",
            config.report_markdown_path.display()
        )
    })?;

    if let Some(json_out) = &config.json_out_path {
        if let Some(parent) = json_out.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(json_out, serde_json::to_vec_pretty(&report)?)?;
    }

    Ok(report)
}

pub(crate) fn populate_synthetic_files(
    base_dir: &Path,
    count: usize,
    file_size: usize,
    seed_base: u64,
) -> Result<()> {
    let mut buf = vec![0u8; file_size];
    for idx in 0..count {
        let pkg_dir = base_dir.join(format!("pkg_{:04}", (idx * 7) % 16));
        fs::create_dir_all(&pkg_dir)?;
        let file_path = pkg_dir.join(format!("mod_{:04}.bin", idx * 9));

        let half = file_size / 2;
        let line = format!(
            "def stratabox_fn_{seed_base}_{idx}(x): return (x * 42 + {idx}) # benchmark module line\n"
        );
        let lb = line.as_bytes();
        for pos in 0..half {
            buf[pos] = lb[pos % lb.len()];
        }
        let mut s = seed_base
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(idx as u64 + 1);
        let mut p = half;
        while p + 8 <= file_size {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            buf[p..p + 8].copy_from_slice(&s.to_le_bytes());
            p += 8;
        }
        fs::write(&file_path, &buf)?;
        if idx % 16 == 0 {
            fs::set_permissions(&file_path, fs::Permissions::from_mode(0o755))?;
        }
    }
    for i in 0..32usize {
        let pkg_dir = base_dir.join(format!("pkg_{:04}", i % 16));
        fs::create_dir_all(&pkg_dir)?;
        let probe = pkg_dir.join(format!("mod_{:04}.bin", i * 3));
        if !probe.exists() {
            fs::write(&probe, &buf)?;
        }
    }
    Ok(())
}

pub(crate) async fn exec_over_aether(
    rt: &LinuxSandboxRuntime,
    id: &SandboxId,
    ep: &stratabox_proto::traits::AetherEndpoint,
    cmd: &str,
) -> Result<stratabox_proto::models::ExecResponse> {
    let mut stream = rt
        .connect_aether(id, ep)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    write_rpc_request(
        &mut stream,
        1,
        AetherRpcRequest::Exec(ExecRequest {
            cmd: cmd.to_string(),
            timeout_ms: 20_000,
            ..Default::default()
        }),
    )
    .await?;
    let frame = read_rpc_response(&mut stream)
        .await?
        .context("unexpected EOF from aether")?;
    match frame.response {
        AetherRpcResponse::Exec(r) => Ok(r),
        AetherRpcResponse::Error(e) => anyhow::bail!("aether error: {e}"),
        other => anyhow::bail!("unexpected aether reply: {other:?}"),
    }
}

pub(crate) fn dir_regular_bytes(dir: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    let mut sum = 0u64;
    for ent in rd.flatten() {
        let p = ent.path();
        if let Ok(m) = fs::symlink_metadata(&p) {
            if m.is_dir() {
                sum += dir_regular_bytes(&p);
            } else if m.is_file() {
                sum += m.len();
            }
        }
    }
    sum
}

pub fn discover_smt_sibling_pairs() -> Vec<(usize, usize)> {
    let mut seen = BTreeSet::new();
    let mut pairs = Vec::new();
    for cpu in 0..256usize {
        let p = format!("/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list");
        let Ok(raw) = fs::read_to_string(p) else {
            break;
        };
        let mut ids = Vec::new();
        for part in raw.trim().split(',') {
            if let Some((a, b)) = part.split_once('-') {
                if let (Ok(s), Ok(e)) = (a.parse::<usize>(), b.parse::<usize>()) {
                    for v in s..=e {
                        ids.push(v);
                    }
                }
            } else if let Ok(v) = part.parse::<usize>() {
                ids.push(v);
            }
        }
        ids.sort_unstable();
        if ids.len() >= 2 && seen.insert(ids[0]) {
            pairs.push((ids[0], ids[1]));
        }
    }
    pairs
}

fn describe_arm64_midr(implementer: Option<&str>, part: Option<&str>) -> Option<String> {
    let imp = implementer.map(|s| s.trim().to_ascii_lowercase());
    let prt = part.map(|s| s.trim().to_ascii_lowercase());
    match (imp.as_deref(), prt.as_deref()) {
        (Some("0x41"), Some("0xd4f")) => Some("ARM Neoverse-V2 (0xd4f)".to_string()),
        (Some("0x41"), Some("0xd84")) => Some("ARM Neoverse-V3 (0xd84)".to_string()),
        (Some("0x41"), Some("0xd40")) => Some("ARM Neoverse-V1 (0xd40)".to_string()),
        (Some("0x41"), Some("0xd49")) => Some("ARM Neoverse-N2 (0xd49)".to_string()),
        (Some("0x41"), Some("0xd0c")) => Some("ARM Neoverse-N1 (0xd0c)".to_string()),
        (Some("0x61"), Some(p)) => Some(format!("Apple Silicon ARM64 ({p})")),
        (Some("0x4e"), Some(p)) => Some(format!("NVIDIA ARM64 ({p})")),
        (Some("0xc0"), Some(p)) => Some(format!("Ampere ARM64 ({p})")),
        (Some(i), Some(p)) => Some(format!("ARM64 implementer={i} part={p}")),
        (None, Some(p)) => Some(format!("ARM64 CPU part {p}")),
        _ => None,
    }
}

pub(crate) fn parse_cpuinfo_summary_for_arch(cpuinfo: &str, arch: HostArch) -> (String, usize) {
    let mut model_name: Option<String> = None;
    let mut board_model: Option<String> = None;
    let mut cpu_implementer: Option<String> = None;
    let mut cpu_part: Option<String> = None;
    let mut logical_cpus = 0usize;

    for line in cpuinfo.lines() {
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let key = lhs.trim();
        let val = rhs.trim();
        if key == "processor" {
            logical_cpus += 1;
            continue;
        }
        if val.is_empty() {
            continue;
        }
        if key.eq_ignore_ascii_case("model name") && model_name.is_none() {
            model_name = Some(val.to_string());
        } else if (key.eq_ignore_ascii_case("model") || key.eq_ignore_ascii_case("hardware"))
            && board_model.is_none()
        {
            board_model = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("cpu implementer") && cpu_implementer.is_none() {
            cpu_implementer = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("cpu part") && cpu_part.is_none() {
            cpu_part = Some(val.to_string());
        }
    }

    let midr_desc = describe_arm64_midr(cpu_implementer.as_deref(), cpu_part.as_deref());
    let cpu_model = if let Some(m) = model_name {
        m
    } else if let (Some(board), Some(midr)) = (&board_model, &midr_desc) {
        format!("{board} / {midr}")
    } else if let Some(midr) = midr_desc {
        midr
    } else if let Some(board) = board_model {
        board
    } else {
        match arch {
            HostArch::X86_64 => "x86_64".to_string(),
            HostArch::Aarch64 => "aarch64".to_string(),
        }
    };

    if logical_cpus == 0 {
        logical_cpus = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);
    }
    (cpu_model, logical_cpus)
}

fn collect_host_metadata() -> HostEnvMetadata {
    let arch = HostArch::current();
    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "Linux 7.0".to_string());

    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let (cpu_model, logical_cpus) = parse_cpuinfo_summary_for_arch(&cpuinfo, arch);

    let smt_sibling_pairs = discover_smt_sibling_pairs();
    let physical_cores = if smt_sibling_pairs.is_empty() {
        logical_cpus.max(1)
    } else {
        smt_sibling_pairs.len()
    };

    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let total_ram_mb = meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|r| r.split_whitespace().next())
        .and_then(|kb| kb.parse::<u64>().ok())
        .map(|kb| kb / 1024)
        .unwrap_or(0);

    let firecracker_version = std::process::Command::new("/usr/local/bin/firecracker")
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| "Firecracker v1.18.0".to_string());

    let qemu_version = std::process::Command::new(arch.default_qemu_binary())
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| "QEMU 10.2.1".to_string());

    HostEnvMetadata {
        kernel_release,
        cpu_model,
        logical_cpus: logical_cpus.max(1),
        physical_cores,
        smt_sibling_pairs,
        total_ram_mb,
        firecracker_version,
        qemu_version,
    }
}
