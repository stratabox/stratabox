//! Bench 3: Shared host page cache PSS, cold reclamation, and preemption pause.

use super::{Bench3Metrics, DensityPoint};
use crate::node::{EdgeNodeConfig, RunningEdgeNode};
use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use stratabox_proto::models::{
    BackendKind, CreateSandboxRequest, ExecRequest, LayerKind, SandboxState,
};
use stratabox_sandbox::{count_resident_file_bytes, reclaim_cold_file_pages};

pub(crate) async fn run_bench3_memory_and_pause(
    work_dir: &Path,
    agent_bin: &Path,
) -> Result<Bench3Metrics> {
    fs::create_dir_all(work_dir)?;
    let mb = 1024.0 * 1024.0;

    let dataset_bytes = 32 * 1024 * 1024usize;
    let weights_src = work_dir.join("shared_weights_src");
    fs::create_dir_all(weights_src.join("opt/weights"))?;
    let weights_payload: Vec<u8> = (0..dataset_bytes)
        .map(|i| ((i.wrapping_mul(131) ^ (i >> 9)) & 0xff) as u8)
        .collect();
    fs::write(weights_src.join("opt/weights/model.bin"), &weights_payload)?;

    let mut node_cfg = EdgeNodeConfig::new_ephemeral("bench-mem");
    node_cfg.work_dir = work_dir.join("edge_node");
    node_cfg.enable_container_veth = false;
    node_cfg.max_sandboxes = 32;
    node_cfg.agent_binary_path = Some(agent_bin.to_path_buf());
    node_cfg.warm_python_workers = 0;

    let mut edge = RunningEdgeNode::start(node_cfg).await?;
    edge.storage()
        .import_directory("tk/shared-weights:v1", LayerKind::Toolkit, &weights_src)
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let mut density_curve = Vec::new();
    for &n in &[1usize, 4, 8] {
        let (total_pss_kb, total_rss_kb) =
            measure_co_located_pss(&edge, n, true, dataset_bytes).await?;
        let total_pss_mb = total_pss_kb as f64 / 1024.0;
        let total_rss_mb = total_rss_kb as f64 / 1024.0;
        density_curve.push(DensityPoint {
            sandboxes: n,
            shared_erofs_total_pss_mb: total_pss_mb,
            shared_erofs_per_sandbox_pss_mb: total_pss_mb / (n as f64),
            shared_erofs_total_rss_mb: total_rss_mb,
        });
    }

    let (priv_pss_kb, _) = measure_co_located_pss(&edge, 8, false, dataset_bytes).await?;
    let private_copy_8x_total_pss_mb = priv_pss_kb as f64 / 1024.0;
    let private_copy_8x_per_sandbox_pss_mb = private_copy_8x_total_pss_mb / 8.0;
    let shared_8x_pss = density_curve
        .last()
        .map(|d| d.shared_erofs_total_pss_mb)
        .unwrap_or(0.0);
    let pss_saving_at_8x_pct =
        (1.0 - (shared_8x_pss / private_copy_8x_total_pss_mb.max(1.0))) * 100.0;

    let cold_file = work_dir.join("cold_guest_cache_64m.bin");
    let cold_bytes = vec![0x5Au8; 64 * 1024 * 1024];
    fs::write(&cold_file, &cold_bytes)?;
    let _ = fs::read(&cold_file)?;
    let res_before = count_resident_file_bytes(&cold_file)?;
    let t_reclaim = Instant::now();
    let reclaimed = reclaim_cold_file_pages(&cold_file)?;
    let cold_reclaim_ms = t_reclaim.elapsed().as_millis() as u64;
    let res_after = count_resident_file_bytes(&cold_file)?;
    let _ = fs::remove_file(&cold_file);

    let ctr_info = edge
        .daemon()
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::Container,
            base_layer: Some("base:default".into()),
            memory_limit_mb: 512,
            cpu_cores_limit: 2,
            ..Default::default()
        })
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let ctr_id_str = ctr_info.sandbox_id.to_string();

    let _ = edge
        .daemon()
        .exec(
            &ctr_id_str,
            ExecRequest {
                cmd: "python3 -c 'import time\nb = bytearray(b\"M\" * (32 * 1024 * 1024))\nopen(\"/tmp/ctr_mem_ok\", \"w\").write(str(len(b)))\ntime.sleep(30)'".into(),
                background: true,
                ..Default::default()
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    for _ in 0..50 {
        let r = edge
            .daemon()
            .exec(
                &ctr_id_str,
                ExecRequest {
                    cmd: "cat /tmp/ctr_mem_ok 2>/dev/null || true".into(),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        if r.stdout.trim() == "33554432" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let ctr_cg_dir = find_cgroup_leaf_for_id(&ctr_id_str);
    let mem_before_ctr = ctr_cg_dir
        .as_ref()
        .and_then(|p| fs::read_to_string(p.join("memory.current")).ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);

    let t_ctr_pause = Instant::now();
    let ctr_pause_resp = edge
        .daemon()
        .pause_sandbox(&ctr_id_str)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let container_pause_ms = t_ctr_pause.elapsed().as_millis() as u64;
    assert_eq!(ctr_pause_resp.state, SandboxState::Paused);

    let mem_after_ctr = ctr_cg_dir
        .as_ref()
        .and_then(|p| fs::read_to_string(p.join("memory.current")).ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);

    let t_ctr_autoresume = Instant::now();
    let ctr_resumed_exec = edge
        .daemon()
        .exec(
            &ctr_id_str,
            ExecRequest {
                cmd: "cat /tmp/ctr_mem_ok".into(),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let container_auto_resume_exec_ms = t_ctr_autoresume.elapsed().as_millis() as u64;
    assert_eq!(ctr_resumed_exec.stdout.trim(), "33554432");
    assert_eq!(
        edge.daemon().auto_resume_count(&ctr_info.sandbox_id),
        Some(1)
    );
    let _ = edge.daemon().stop_sandbox(&ctr_id_str).await;

    let t_fc_boot = Instant::now();
    let uvm_info = edge
        .daemon()
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            base_layer: Some("base:microvm".into()),
            memory_limit_mb: 256,
            cpu_cores_limit: 2,
            ..Default::default()
        })
        .await
        .map_err(|e| anyhow::anyhow!("Firecracker MicroVM boot failed: {e}"))?;
    let microvm_cold_boot_ms = t_fc_boot.elapsed().as_millis() as u64;
    let uvm_id_str = uvm_info.sandbox_id.to_string();

    let prep_uvm = edge
        .daemon()
        .exec(
            &uvm_id_str,
            ExecRequest {
                cmd: "dd if=/dev/zero of=/tmp/fault48m.bin bs=1M count=48 2>/dev/null && echo FC_AUTORESUME_OK > /tmp/fc_tok && cat /tmp/fc_tok".into(),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert_eq!(prep_uvm.stdout.trim(), "FC_AUTORESUME_OK");

    let uvm_cg_dir = find_cgroup_leaf_for_id(&uvm_id_str);
    let fc_pid_before = uvm_cg_dir
        .as_ref()
        .and_then(|p| fs::read_to_string(p.join("cgroup.procs")).ok())
        .and_then(|s| s.lines().next().and_then(|l| l.trim().parse::<u32>().ok()))
        .unwrap_or(0);
    let fc_rss_before = read_pid_rss_bytes(fc_pid_before);

    let t_fc_pause = Instant::now();
    let fc_pause = edge
        .daemon()
        .pause_sandbox(&uvm_id_str)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let microvm_pause_snapshot_ms = t_fc_pause.elapsed().as_millis() as u64;
    assert_eq!(fc_pause.state, SandboxState::Paused);

    let fc_rss_after = if fc_pid_before > 0 && Path::new(&format!("/proc/{fc_pid_before}")).exists()
    {
        read_pid_rss_bytes(fc_pid_before)
    } else {
        0
    };

    let t_fc_autoresume = Instant::now();
    let fc_after = edge
        .daemon()
        .exec(
            &uvm_id_str,
            ExecRequest {
                cmd: "cat /tmp/fc_tok && stat -c %s /tmp/fault48m.bin".into(),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let microvm_auto_resume_exec_ms = t_fc_autoresume.elapsed().as_millis() as u64;
    assert!(fc_after.stdout.contains("FC_AUTORESUME_OK"));
    assert!(fc_after.stdout.contains("50331648"));
    assert_eq!(
        edge.daemon().auto_resume_count(&uvm_info.sandbox_id),
        Some(1)
    );

    let _ = edge.daemon().stop_sandbox(&uvm_id_str).await;
    edge.shutdown().await;

    let fc_rss_before_mb = (fc_rss_before.max(fc_pause.reclaimed_bytes)) as f64 / mb;
    let fc_rss_after_mb = fc_rss_after as f64 / mb;
    let microvm_host_ram_reclaimed_pct =
        (1.0 - (fc_rss_after_mb / fc_rss_before_mb.max(1.0))) * 100.0;

    Ok(Bench3Metrics {
        shared_dataset_mb: dataset_bytes as f64 / mb,
        density_curve,
        private_copy_8x_total_pss_mb,
        private_copy_8x_per_sandbox_pss_mb,
        pss_saving_at_8x_pct,
        cold_file_mb: 64.0,
        cold_resident_before_mb: res_before as f64 / mb,
        cold_reclaimed_mb: reclaimed as f64 / mb,
        cold_resident_after_mb: res_after as f64 / mb,
        cold_reclaim_ms,
        container_mem_before_pause_mb: mem_before_ctr as f64 / mb,
        container_mem_after_pause_mb: mem_after_ctr as f64 / mb,
        container_reclaimed_reported_mb: ctr_pause_resp.reclaimed_bytes as f64 / mb,
        container_pause_ms,
        container_auto_resume_exec_ms,
        microvm_cold_boot_ms,
        microvm_vmm_rss_before_pause_mb: fc_rss_before_mb,
        microvm_vmm_rss_after_pause_mb: fc_rss_after_mb,
        microvm_host_ram_reclaimed_pct,
        microvm_pause_snapshot_ms,
        microvm_auto_resume_exec_ms,
    })
}

async fn measure_co_located_pss(
    edge: &RunningEdgeNode,
    n: usize,
    use_shared_erofs: bool,
    dataset_bytes: usize,
) -> Result<(u64, u64)> {
    let mut ids = Vec::with_capacity(n);
    let mut worker_host_pids = Vec::with_capacity(n);

    for idx in 0..n {
        let info = edge
            .daemon()
            .create_sandbox(CreateSandboxRequest {
                backend: BackendKind::Container,
                base_layer: Some("base:default".into()),
                toolkit_layers: if use_shared_erofs {
                    vec!["tk/shared-weights:v1".into()]
                } else {
                    Vec::new()
                },
                memory_limit_mb: 512,
                cpu_cores_limit: 1,
                ..Default::default()
            })
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let sid = info.sandbox_id.to_string();

        let py_holder = if use_shared_erofs {
            "python3 -c 'import mmap, time\nf = open(\"/opt/weights/model.bin\", \"rb\")\nm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)\ns = sum(m[i] for i in range(0, len(m), 4096))\nopen(\"/tmp/mapped_ok\", \"w\").write(str(s))\ntime.sleep(30)'".to_string()
        } else {
            format!(
                "python3 -c 'import mmap, os, time\np = \"/workspace/priv_{idx}.bin\"\nwith open(p, \"wb\") as w:\n    w.write(b\"P\" * {dataset_bytes})\nf = open(p, \"rb\")\nm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)\ns = sum(m[i] for i in range(0, len(m), 4096))\nopen(\"/tmp/mapped_ok\", \"w\").write(str(s))\ntime.sleep(30)'"
            )
        };

        let _ = edge
            .daemon()
            .exec(
                &sid,
                ExecRequest {
                    cmd: py_holder,
                    background: true,
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        ids.push(sid);
    }

    for sid in &ids {
        for _ in 0..60 {
            let chk = edge
                .daemon()
                .exec(
                    sid,
                    ExecRequest {
                        cmd: "test -s /tmp/mapped_ok && echo READY || true".into(),
                        ..Default::default()
                    },
                )
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            if chk.stdout.contains("READY") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if let Some(cg) = find_cgroup_leaf_for_id(sid) {
            if let Ok(procs) = fs::read_to_string(cg.join("cgroup.procs")) {
                for line in procs.lines() {
                    if let Ok(pid) = line.trim().parse::<u32>() {
                        let comm =
                            fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
                        if comm.trim().starts_with("python") {
                            worker_host_pids.push(pid);
                        }
                    }
                }
            }
        }
    }

    let mut total_pss_kb = 0u64;
    let mut total_rss_kb = 0u64;
    for pid in worker_host_pids {
        let (pss, rss) = read_smaps_rollup_kb(pid);
        total_pss_kb += pss;
        total_rss_kb += rss;
    }

    for sid in ids {
        let _ = edge.daemon().stop_sandbox(&sid).await;
    }

    Ok((total_pss_kb, total_rss_kb))
}

fn find_cgroup_leaf_for_id(sandbox_id: &str) -> Option<PathBuf> {
    let rd = fs::read_dir("/sys/fs/cgroup").ok()?;
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with("stratabox") && ent.path().is_dir() {
            let cand = ent.path().join(sandbox_id);
            if cand.is_dir() {
                return Some(cand);
            }
        }
    }
    None
}

fn read_smaps_rollup_kb(pid: u32) -> (u64, u64) {
    let Ok(text) = fs::read_to_string(format!("/proc/{pid}/smaps_rollup")) else {
        return (0, 0);
    };
    let mut pss_kb = 0u64;
    let mut rss_kb = 0u64;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Pss:") {
            pss_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Rss:") {
            rss_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    (pss_kb, rss_kb)
}

fn read_pid_rss_bytes(pid: u32) -> u64 {
    if pid == 0 {
        return 0;
    }
    let Ok(statm) = fs::read_to_string(format!("/proc/{pid}/statm")) else {
        return 0;
    };
    let pages = statm
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    pages * 4096
}
