//! Bench 2: Composable EROFS (`Base + Workspace + Toolkit`) vs. `tar.gz` extraction.

use super::{dir_regular_bytes, exec_over_aether, populate_synthetic_files, Bench2Metrics};
use crate::bootstrap::{ensure_default_base_erofs, register_default_base_layers};
use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, CreateSandboxRequest, LayerKind};
use stratabox_proto::traits::{RootfsSpec, SandboxRuntime, SandboxSpawnSpec, StorageProvider};
use stratabox_sandbox::{LinuxSandboxRuntime, SandboxRuntimeConfig};
use stratabox_storage::{EagerTarGzBaseline, LinuxStorageProvider};
use uuid::Uuid;

pub(crate) async fn run_bench2_composable_erofs(
    work_dir: &Path,
    agent_bin: &Path,
) -> Result<Bench2Metrics> {
    fs::create_dir_all(work_dir)?;
    let n_sandboxes = 12usize;
    let ws_files = 128usize;
    let tk_files = 64usize;

    let ws_src = work_dir.join("ws_src");
    let tk_src = work_dir.join("tk_src");
    let combined_tar_src = work_dir.join("combined_src");
    populate_synthetic_files(
        &ws_src.join("workspace/repo"),
        ws_files,
        ON_DEMAND_CHUNK_BYTES,
        201,
    )?;
    fs::write(
        ws_src.join("workspace/repo/issue_spec.json"),
        br#"{"repo":"swe-django-11099","target_fix":"ok"}"#,
    )?;

    populate_synthetic_files(
        &tk_src.join("opt/toolkit/assets"),
        tk_files,
        ON_DEMAND_CHUNK_BYTES,
        301,
    )?;
    fs::create_dir_all(tk_src.join("opt/toolkit"))?;
    fs::write(
        tk_src.join("opt/toolkit/dsh_eval.py"),
        b"import json\ndef evaluate(spec_path):\n    with open(spec_path) as f:\n        d = json.load(f)\n    return d['repo'] + ':' + d['target_fix']\n",
    )?;
    populate_synthetic_files(
        &combined_tar_src.join("workspace/repo"),
        ws_files,
        ON_DEMAND_CHUNK_BYTES,
        201,
    )?;
    fs::write(
        combined_tar_src.join("workspace/repo/issue_spec.json"),
        br#"{"repo":"swe-django-11099","target_fix":"ok"}"#,
    )?;
    populate_synthetic_files(
        &combined_tar_src.join("opt/toolkit/assets"),
        tk_files,
        ON_DEMAND_CHUNK_BYTES,
        301,
    )?;
    fs::create_dir_all(combined_tar_src.join("opt/toolkit"))?;
    fs::write(
        combined_tar_src.join("opt/toolkit/dsh_eval.py"),
        b"import json\ndef evaluate(spec_path):\n    with open(spec_path) as f:\n        d = json.load(f)\n    return d['repo'] + ':' + d['target_fix']\n",
    )?;

    let tar_store =
        EagerTarGzBaseline::new(work_dir.join("archives")).map_err(|e| anyhow::anyhow!("{e}"))?;
    let archive_path = tar_store
        .publish_tar_gz("swe_ws_tk", &combined_tar_src)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let tar_archive_bytes = fs::metadata(&archive_path)?.len();

    let base_erofs = work_dir.join("base-default.erofs");
    ensure_default_base_erofs(&base_erofs, agent_bin)?;

    let trace_cmd = r#"python3 -c "import sys; sys.path.insert(0, '/opt/toolkit'); import dsh_eval; r = dsh_eval.evaluate('/workspace/repo/issue_spec.json'); open('/workspace/patch.diff', 'w').write(r + '\n'); print('TRACE_OK=' + r)""#;

    let tar_storage = LinuxStorageProvider::new(work_dir.join("tar_storage"))
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    register_default_base_layers(&tar_storage, &base_erofs)?;

    let tar_cg = PathBuf::from(format!(
        "/sys/fs/cgroup/stratabox-b2-tar-{}",
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    let tar_rt = Arc::new(
        LinuxSandboxRuntime::new(SandboxRuntimeConfig {
            edge_id: "bench-tar".into(),
            agent_binary_path: Some(agent_bin.to_path_buf()),
            cgroup_parent: tar_cg.clone(),
            enable_container_veth: false,
            fncall_pool_size: 1,
            warm_python_workers: 0,
            ..Default::default()
        })
        .map_err(|e| anyhow::anyhow!("{e}"))?,
    );

    let t_tar_total = Instant::now();
    let t_tar_setup = Instant::now();
    let mut tar_sandboxes = Vec::with_capacity(n_sandboxes);
    let mut tar_setup_tasks = Vec::with_capacity(n_sandboxes);
    let local_tar_cache = work_dir.join("tar_local_cache");

    for idx in 0..n_sandboxes {
        let st = tar_storage.clone();
        let rt = Arc::clone(&tar_rt);
        let arch_dir = work_dir.join("archives");
        let cache_d = local_tar_cache.clone();
        let rt_dir = work_dir.join(format!("tar_rt_{idx}"));
        tar_setup_tasks.push(tokio::spawn(async move {
            let id = SandboxId::generate("benchtar", BackendKind::Container)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let rootfs = st
                .prepare_rootfs(&RootfsSpec {
                    sandbox_id: id.clone(),
                    backend: BackendKind::Container,
                    base_layer: Some("base:default".into()),
                    workspace_layers: Vec::new(),
                    toolkit_layers: Vec::new(),
                    scratch_quota_mb: None,
                    enable_docker_disk: false,
                })
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;

            let merged_target = rootfs.merged_dir.clone();
            let extract_rep = tokio::task::spawn_blocking(move || {
                let b = EagerTarGzBaseline::new(arch_dir).map_err(|e| anyhow::anyhow!("{e}"))?;
                b.pull_and_extract_to_sandboxes("swe_ws_tk", &cache_d, &[merged_target], false)
                    .map_err(|e| anyhow::anyhow!("{e}"))
            })
            .await??;

            let spawned = rt
                .spawn(
                    &SandboxSpawnSpec {
                        sandbox_id: id.clone(),
                        request: CreateSandboxRequest::default(),
                        host_runtime_dir: rt_dir,
                    },
                    &rootfs,
                )
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            Ok::<_, anyhow::Error>((id, rootfs, spawned, extract_rep.local_bytes_written))
        }));
    }

    let mut tar_written_bytes = tar_archive_bytes;
    for t in tar_setup_tasks {
        let (id, rootfs, spawned, w) = t.await??;
        tar_written_bytes += w;
        tar_sandboxes.push((id, rootfs, spawned));
    }
    let tar_setup_ms = t_tar_setup.elapsed().as_millis() as u64;

    let t_tar_trace = Instant::now();
    let mut tar_exec_tasks = Vec::with_capacity(n_sandboxes);
    for (id, rootfs, spawned) in &tar_sandboxes {
        let rt = Arc::clone(&tar_rt);
        let sid = id.clone();
        let ep = spawned.aether_endpoint.clone();
        let upper = rootfs.upper_dir.clone();
        let cmd = trace_cmd.to_string();
        tar_exec_tasks.push(tokio::spawn(async move {
            let out = exec_over_aether(&rt, &sid, &ep, &cmd).await?;
            assert!(
                out.stdout.contains("TRACE_OK=swe-django-11099:ok"),
                "got {}",
                out.stdout
            );
            let patch_len = fs::metadata(upper.join("workspace/patch.diff"))
                .map(|m| m.len())
                .unwrap_or(0);
            Ok::<u64, anyhow::Error>(patch_len)
        }));
    }
    for t in tar_exec_tasks {
        tar_written_bytes += t.await??;
    }
    let tar_trace_ms = t_tar_trace.elapsed().as_millis() as u64;
    let tar_total_ms = t_tar_total.elapsed().as_millis() as u64;

    for (id, rootfs, _) in tar_sandboxes {
        let _ = tar_rt.stop(&id).await;
        let _ = tar_storage.cleanup_rootfs(&id, &rootfs).await;
    }
    drop(tar_rt);
    drop(tar_storage);
    let _ = fs::remove_dir(&tar_cg);

    let erofs_storage = LinuxStorageProvider::new(work_dir.join("erofs_storage"))
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    register_default_base_layers(&erofs_storage, &base_erofs)?;
    let ws_rec = erofs_storage
        .import_directory("ws/swe-django-11099:v1", LayerKind::Workspace, &ws_src)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let tk_rec = erofs_storage
        .import_directory("tk/deepseek-harness:v4.1", LayerKind::Toolkit, &tk_src)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    erofs_storage.metrics().reset();

    let erofs_cg = PathBuf::from(format!(
        "/sys/fs/cgroup/stratabox-b2-erofs-{}",
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    let erofs_rt = Arc::new(
        LinuxSandboxRuntime::new(SandboxRuntimeConfig {
            edge_id: "bench-erofs".into(),
            agent_binary_path: Some(agent_bin.to_path_buf()),
            cgroup_parent: erofs_cg.clone(),
            enable_container_veth: false,
            fncall_pool_size: 1,
            warm_python_workers: 0,
            ..Default::default()
        })
        .map_err(|e| anyhow::anyhow!("{e}"))?,
    );

    let t_erofs_total = Instant::now();
    let t_erofs_setup = Instant::now();
    let mut erofs_setup_tasks = Vec::with_capacity(n_sandboxes);
    for idx in 0..n_sandboxes {
        let st = erofs_storage.clone();
        let rt = Arc::clone(&erofs_rt);
        let rt_dir = work_dir.join(format!("erofs_rt_{idx}"));
        erofs_setup_tasks.push(tokio::spawn(async move {
            let id = SandboxId::generate("bencherofs", BackendKind::Container)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let rootfs = st
                .prepare_rootfs(&RootfsSpec {
                    sandbox_id: id.clone(),
                    backend: BackendKind::Container,
                    base_layer: Some("base:default".into()),
                    workspace_layers: vec!["ws/swe-django-11099:v1".into()],
                    toolkit_layers: vec!["tk/deepseek-harness:v4.1".into()],
                    scratch_quota_mb: None,
                    enable_docker_disk: false,
                })
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let spawned = rt
                .spawn(
                    &SandboxSpawnSpec {
                        sandbox_id: id.clone(),
                        request: CreateSandboxRequest {
                            base_layer: Some("base:default".into()),
                            workspace_layers: vec!["ws/swe-django-11099:v1".into()],
                            toolkit_layers: vec!["tk/deepseek-harness:v4.1".into()],
                            ..Default::default()
                        },
                        host_runtime_dir: rt_dir,
                    },
                    &rootfs,
                )
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            Ok::<_, anyhow::Error>((id, rootfs, spawned))
        }));
    }

    let mut erofs_sandboxes = Vec::with_capacity(n_sandboxes);
    for t in erofs_setup_tasks {
        erofs_sandboxes.push(t.await??);
    }
    let erofs_setup_ms = t_erofs_setup.elapsed().as_millis() as u64;
    let shared_erofs_mounts = erofs_storage.active_erofs_mount_count();

    let t_erofs_trace = Instant::now();
    let mut erofs_exec_tasks = Vec::with_capacity(n_sandboxes);
    for (id, rootfs, spawned) in &erofs_sandboxes {
        let rt = Arc::clone(&erofs_rt);
        let sid = id.clone();
        let ep = spawned.aether_endpoint.clone();
        let upper = rootfs.upper_dir.clone();
        let cmd = trace_cmd.to_string();
        erofs_exec_tasks.push(tokio::spawn(async move {
            let out = exec_over_aether(&rt, &sid, &ep, &cmd).await?;
            assert!(
                out.stdout.contains("TRACE_OK=swe-django-11099:ok"),
                "got {}",
                out.stdout
            );
            Ok::<u64, anyhow::Error>(dir_regular_bytes(&upper))
        }));
    }
    let mut erofs_written_bytes = ws_rec.size_bytes + tk_rec.size_bytes;
    for t in erofs_exec_tasks {
        erofs_written_bytes += t.await??;
    }
    let erofs_trace_ms = t_erofs_trace.elapsed().as_millis() as u64;
    let erofs_total_ms = t_erofs_total.elapsed().as_millis() as u64;

    for (id, rootfs, _) in erofs_sandboxes {
        let _ = erofs_rt.stop(&id).await;
        let _ = erofs_storage.cleanup_rootfs(&id, &rootfs).await;
    }
    drop(erofs_rt);
    drop(erofs_storage);
    let _ = fs::remove_dir(&erofs_cg);

    let mb = 1024.0 * 1024.0;
    let tar_disk_writes_mb = tar_written_bytes as f64 / mb;
    let erofs_disk_writes_mb = erofs_written_bytes as f64 / mb;

    Ok(Bench2Metrics {
        concurrent_sandboxes: n_sandboxes,
        workspace_logical_mb: (ws_files * ON_DEMAND_CHUNK_BYTES) as f64 / mb,
        toolkit_logical_mb: (tk_files * ON_DEMAND_CHUNK_BYTES) as f64 / mb,
        tar_archive_mb: tar_archive_bytes as f64 / mb,
        tar_setup_ms,
        tar_trace_ms,
        tar_total_ms,
        tar_disk_writes_mb,
        erofs_setup_ms,
        erofs_trace_ms,
        erofs_total_ms,
        erofs_disk_writes_mb,
        shared_erofs_mounts,
        setup_speedup_x: tar_setup_ms as f64 / (erofs_setup_ms.max(1) as f64),
        total_speedup_x: tar_total_ms as f64 / (erofs_total_ms.max(1) as f64),
        write_reduction_x: tar_disk_writes_mb / erofs_disk_writes_mb.max(0.01),
    })
}
