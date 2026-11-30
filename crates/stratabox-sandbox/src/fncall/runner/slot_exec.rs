//! Per-invocation warm-Python dispatch, host/in-slot compilation cache wiring, and container retry execution.

use crate::fncall::collect_workspace_output_files;
use crate::fncall::compile_cache::{
    compute_compile_cache_key, harvest_slot_ccache_events, parse_cacheable_compile_command,
};
use crate::fncall::env::{
    default_commands_for_language, default_source_filename, stage_workspace_files,
};
use crate::fncall::gpu::GpuAllocationLease;
use crate::fncall::slot::ContainerWorkerSlot;
use crate::fncall::warm_python::{WarmPyReq, WarmPyResp};
use crate::fncall::FnCallPool;
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use stratabox_proto::constants::DEFAULT_MAX_STDOUT_BYTES;
use stratabox_proto::error::{ApiError, ApiResult, ErrorCode};
use stratabox_proto::models::{FnCallInvokeRequest, FnCallInvokeResponse};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

const MAX_FNCALL_OUTPUT_FILES_BYTES: usize = 16 * 1024 * 1024;

impl FnCallPool {
    pub(super) async fn execute_in_slot(
        &self,
        slot: &mut ContainerWorkerSlot,
        req: &FnCallInvokeRequest,
        sanitized_env: &BTreeMap<String, String>,
        eligible_warm_py: bool,
        gpu_lease: &GpuAllocationLease,
        lowered_slot_pids: Option<u32>,
    ) -> ApiResult<FnCallInvokeResponse> {
        let max_out = if req.max_output_bytes == 0 {
            DEFAULT_MAX_STDOUT_BYTES
        } else {
            req.max_output_bytes
        };
        let timeout_ms = req.timeout_ms.max(50);

        let main_file = default_source_filename(&req.language);
        stage_workspace_files(
            &slot.workspace_dir,
            main_file,
            &req.code,
            &req.files,
            &req.files_b64,
        )?;

        let mut rebuilt_once = false;

        if eligible_warm_py {
            let mut already_warm = slot.warm_py.is_some();
            if !already_warm && slot.ensure_warm_python().await.is_ok() {
                already_warm = true;
            }

            let work_dir_str = slot.in_container_workspace_str().to_string();
            if let Some(py) = slot.warm_py.as_mut() {
                let det_str = if gpu_lease.hardware_detected {
                    "1"
                } else {
                    "0"
                };
                let wire_req = WarmPyReq {
                    op: "exec",
                    work_dir: &work_dir_str,
                    code: &req.code,
                    stdin: req.stdin.as_deref(),
                    max_output_bytes: max_out,
                    cuda_visible_devices: &gpu_lease.cuda_visible_devices,
                    gpu_hardware_detected: det_str,
                    gpu_allocation_mode: gpu_lease.allocation_mode,
                    env: sanitized_env,
                };
                let mut line =
                    serde_json::to_vec(&wire_req).map_err(|e| ApiError::internal(e.to_string()))?;
                line.push(b'\n');

                let io_fut = async {
                    py.req_writer.write_all(&line).await?;
                    py.req_writer.flush().await?;
                    let mut resp_line = String::new();
                    let n = py.resp_reader.read_line(&mut resp_line).await?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "warm python worker exited during invocation",
                        ));
                    }
                    let parsed: WarmPyResp = serde_json::from_str(&resp_line)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    Ok::<WarmPyResp, io::Error>(parsed)
                };

                match tokio::time::timeout(Duration::from_millis(timeout_ms), io_fut).await {
                    Ok(Ok(py_resp)) => {
                        let output_files_b64 = if req.return_workspace_files {
                            collect_workspace_output_files(
                                &slot.workspace_dir,
                                MAX_FNCALL_OUTPUT_FILES_BYTES,
                            )
                        } else {
                            BTreeMap::new()
                        };
                        return Ok(FnCallInvokeResponse {
                            exit_code: py_resp.exit_code,
                            stdout: py_resp.stdout,
                            stderr: py_resp.stderr,
                            truncated: py_resp.truncated,
                            compile_duration_ms: 0,
                            run_duration_ms: py_resp.run_duration_ms,
                            warm_hit: already_warm,
                            edge_id: self.edge_id.clone(),
                            output_files_b64,
                        });
                    }
                    Ok(Err(_broken)) => {
                        slot.kill_warm_python();
                        if slot.ensure_warm_python().await.is_err() {
                            if !self.rebuild_broken_slot(slot).await {
                                return Err(ApiError::sandbox_failed(
                                    "FnCall container slot died and failed to rebuild",
                                ));
                            }
                            rebuilt_once = true;
                            if let Some(pids) = lowered_slot_pids {
                                let _ = slot.set_pids_max(pids);
                            }
                            stage_workspace_files(
                                &slot.workspace_dir,
                                main_file,
                                &req.code,
                                &req.files,
                                &req.files_b64,
                            )?;
                            let _ = slot.ensure_warm_python().await;
                        }
                    }
                    Err(_elapsed) => {
                        slot.kill_warm_python();
                        if slot.ensure_warm_python().await.is_err()
                            && self.rebuild_broken_slot(slot).await
                        {
                            let _ = slot.ensure_warm_python().await;
                        }
                        return Err(ApiError::timeout(format!(
                            "FnCall warm python execution exceeded timeout ({timeout_ms}ms)"
                        )));
                    }
                }
            }
        }

        let (default_compile, default_run) = default_commands_for_language(&req.language);
        let compile_cmd = req.compile_cmd.as_deref().or(if req.run_cmd.is_none() {
            default_compile
        } else {
            None
        });
        let run_cmd = req.run_cmd.as_deref().unwrap_or(default_run);

        let mut compile_duration_ms;
        let mut recorded_compile_telemetry = false;
        let (run_out, run_duration_ms) = loop {
            compile_duration_ms = 0;
            if let Some(cc) = compile_cmd {
                let t0 = Instant::now();
                let parsed_opt = parse_cacheable_compile_command(cc);
                let mut cache_miss_target: Option<(String, std::path::PathBuf)> = None;
                let mut served_from_host_cache = false;

                if let Some(ref parsed) = parsed_opt {
                    if let Ok(key) =
                        compute_compile_cache_key(parsed, &slot.workspace_dir, sanitized_env)
                    {
                        let out_host_path = slot.workspace_dir.join(&parsed.output_rel_path);
                        match self
                            .compile_cache
                            .try_materialize_cached(&key, &out_host_path)
                        {
                            Ok(Some(_)) => {
                                compile_duration_ms = t0.elapsed().as_millis() as u64;
                                if !recorded_compile_telemetry {
                                    self.compile_cache_hits.fetch_add(1, Ordering::Relaxed);
                                    recorded_compile_telemetry = true;
                                }
                                served_from_host_cache = true;
                            }
                            Ok(None) => {
                                if !recorded_compile_telemetry {
                                    self.compile_cache_misses.fetch_add(1, Ordering::Relaxed);
                                    recorded_compile_telemetry = true;
                                }
                                cache_miss_target = Some((key, out_host_path));
                            }
                            Err(_) => {}
                        }
                    }
                }

                if !served_from_host_cache {
                    let bypass_cc;
                    let effective_cc = if cache_miss_target.is_some() {
                        bypass_cc = format!("STRATABOX_CCACHE_BYPASS=1 {cc}");
                        bypass_cc.as_str()
                    } else {
                        cc
                    };

                    match slot
                        .run_command_in_container(
                            effective_cc,
                            sanitized_env,
                            None,
                            gpu_lease,
                            timeout_ms,
                            max_out,
                        )
                        .await
                    {
                        Ok(comp_out) => {
                            compile_duration_ms = t0.elapsed().as_millis() as u64;
                            if cache_miss_target.is_none() {
                                let (ext_hits, ext_misses) =
                                    harvest_slot_ccache_events(&slot.tmp_dir);
                                if ext_hits > 0 || ext_misses > 0 {
                                    self.compile_cache_hits
                                        .fetch_add(ext_hits, Ordering::Relaxed);
                                    self.compile_cache_misses
                                        .fetch_add(ext_misses, Ordering::Relaxed);
                                    self.compile_cache
                                        .record_external_events(ext_hits, ext_misses);
                                }
                            }
                            if comp_out.exit_code != 0 {
                                let output_files_b64 = if req.return_workspace_files {
                                    collect_workspace_output_files(
                                        &slot.workspace_dir,
                                        MAX_FNCALL_OUTPUT_FILES_BYTES,
                                    )
                                } else {
                                    BTreeMap::new()
                                };
                                return Ok(FnCallInvokeResponse {
                                    exit_code: comp_out.exit_code,
                                    stdout: comp_out.stdout,
                                    stderr: comp_out.stderr,
                                    truncated: comp_out.truncated,
                                    compile_duration_ms,
                                    run_duration_ms: 0,
                                    warm_hit: false,
                                    edge_id: self.edge_id.clone(),
                                    output_files_b64,
                                });
                            }
                            if let Some((ref key, ref out_host_path)) = cache_miss_target {
                                if out_host_path.is_file() {
                                    let _ = self.compile_cache.store_compiled_artifact(
                                        key,
                                        out_host_path,
                                        &comp_out.stdout,
                                        &comp_out.stderr,
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            if !rebuilt_once && slot.is_broken() && e.code != ErrorCode::Timeout {
                                if !self.rebuild_broken_slot(slot).await {
                                    return Err(ApiError::sandbox_failed(format!(
                                        "FnCall container slot died and failed to rebuild: {e}"
                                    )));
                                }
                                rebuilt_once = true;
                                if let Some(pids) = lowered_slot_pids {
                                    let _ = slot.set_pids_max(pids);
                                }
                                stage_workspace_files(
                                    &slot.workspace_dir,
                                    main_file,
                                    &req.code,
                                    &req.files,
                                    &req.files_b64,
                                )?;
                                continue;
                            }
                            return Err(e);
                        }
                    }
                }
            }

            let t_run = Instant::now();
            match slot
                .run_command_in_container(
                    run_cmd,
                    sanitized_env,
                    req.stdin.as_deref(),
                    gpu_lease,
                    timeout_ms,
                    max_out,
                )
                .await
            {
                Ok(out) => {
                    let (ext_hits, ext_misses) = harvest_slot_ccache_events(&slot.tmp_dir);
                    if ext_hits > 0 || ext_misses > 0 {
                        self.compile_cache_hits
                            .fetch_add(ext_hits, Ordering::Relaxed);
                        self.compile_cache_misses
                            .fetch_add(ext_misses, Ordering::Relaxed);
                        self.compile_cache
                            .record_external_events(ext_hits, ext_misses);
                    }
                    break (out, t_run.elapsed().as_millis() as u64);
                }
                Err(e) => {
                    if !rebuilt_once && slot.is_broken() && e.code != ErrorCode::Timeout {
                        if !self.rebuild_broken_slot(slot).await {
                            return Err(ApiError::sandbox_failed(format!(
                                "FnCall container slot died and failed to rebuild: {e}"
                            )));
                        }
                        rebuilt_once = true;
                        if let Some(pids) = lowered_slot_pids {
                            let _ = slot.set_pids_max(pids);
                        }
                        stage_workspace_files(
                            &slot.workspace_dir,
                            main_file,
                            &req.code,
                            &req.files,
                            &req.files_b64,
                        )?;
                        continue;
                    }
                    return Err(e);
                }
            }
        };

        let output_files_b64 = if req.return_workspace_files {
            collect_workspace_output_files(&slot.workspace_dir, MAX_FNCALL_OUTPUT_FILES_BYTES)
        } else {
            BTreeMap::new()
        };

        Ok(FnCallInvokeResponse {
            exit_code: run_out.exit_code,
            stdout: run_out.stdout,
            stderr: run_out.stderr,
            truncated: run_out.truncated,
            compile_duration_ms,
            run_duration_ms,
            warm_hit: false,
            edge_id: self.edge_id.clone(),
            output_files_b64,
        })
    }
}
