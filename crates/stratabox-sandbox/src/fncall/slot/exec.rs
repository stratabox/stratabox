//! Host-side warm Python lifecycle and command execution inside `ContainerWorkerSlot`.

use super::pid1::{
    send_slot_rpc_blocking, SlotRpcError, SlotRpcHeader, MAX_INLINE_CMD_BYTES, SLOT_OP_KILL_PGID,
    SLOT_OP_SPAWN_CMD, SLOT_OP_SPAWN_WARM_PY,
};
use super::{CmdCapture, ContainerWorkerSlot};
use crate::common::proc_fs::create_pipe_cloexec;
use crate::fncall::gpu::GpuAllocationLease;
use crate::fncall::render_fncall_env_wrapper;
use crate::fncall::warm_python::WarmPythonProcess;
use std::collections::BTreeMap;
use std::io;
use std::os::fd::AsRawFd;
use std::time::Duration;
use stratabox_proto::error::{ApiError, ApiResult};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};

impl ContainerWorkerSlot {
    pub(crate) async fn ensure_warm_python(&mut self) -> io::Result<bool> {
        if self.broken {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "FnCall container slot is marked broken",
            ));
        }
        if self.warm_py.is_some() {
            return Ok(true);
        }

        let (child_req_rd, host_req_wr) =
            create_pipe_cloexec().map_err(|e| io::Error::other(e.to_string()))?;
        let (host_resp_rd, child_resp_wr) =
            create_pipe_cloexec().map_err(|e| io::Error::other(e.to_string()))?;

        let ctrl_fd = self.ctrl_sock.as_raw_fd();
        let fd_a = child_req_rd.as_raw_fd();
        let fd_b = child_resp_wr.as_raw_fd();
        let hdr = SlotRpcHeader {
            op: SLOT_OP_SPAWN_WARM_PY,
            gpu_detected: 0,
            cuda_len: 0,
            mode_len: 0,
            cmd_len: 0,
            target_pgid: 0,
        };
        let reply = match send_slot_rpc_blocking(ctrl_fd, &hdr, &[], &[fd_a, fd_b]) {
            Ok(r) => r,
            Err(rpc_err) => {
                if matches!(rpc_err, SlotRpcError::CtrlBroken(_)) {
                    self.broken = true;
                }
                return Err(rpc_err.into_io_error());
            }
        };
        drop(child_req_rd);
        drop(child_resp_wr);

        let req_writer = tokio::fs::File::from_std(std::fs::File::from(host_req_wr));
        let mut resp_reader =
            BufReader::new(tokio::fs::File::from_std(std::fs::File::from(host_resp_rd)));

        let mut ready_line = String::new();
        let n = tokio::time::timeout(
            Duration::from_secs(5),
            resp_reader.read_line(&mut ready_line),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "warm python handshake timeout"))??;
        if n == 0 || ready_line.trim() != "READY" {
            self.kill_in_ns_pgid(reply.in_ns_pgid);
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("unexpected warm python greeting: {ready_line:?}"),
            ));
        }

        self.warm_py = Some(WarmPythonProcess {
            in_ns_pgid: reply.in_ns_pgid,
            req_writer,
            resp_reader,
        });
        Ok(false)
    }

    fn kill_in_ns_pgid(&mut self, pgid: i32) {
        if pgid <= 1 {
            return;
        }
        let hdr = SlotRpcHeader {
            op: SLOT_OP_KILL_PGID,
            gpu_detected: 0,
            cuda_len: 0,
            mode_len: 0,
            cmd_len: 0,
            target_pgid: pgid,
        };
        if let Err(SlotRpcError::CtrlBroken(_)) =
            send_slot_rpc_blocking(self.ctrl_sock.as_raw_fd(), &hdr, &[], &[])
        {
            self.broken = true;
        }
    }

    pub(crate) fn kill_warm_python(&mut self) {
        if let Some(py) = self.warm_py.take() {
            self.kill_in_ns_pgid(py.in_ns_pgid);
        }
    }

    pub(crate) async fn run_command_in_container(
        &mut self,
        shell_cmd: &str,
        env: &BTreeMap<String, String>,
        stdin_data: Option<&str>,
        gpu_lease: &GpuAllocationLease,
        timeout_ms: u64,
        max_output_bytes: usize,
    ) -> ApiResult<CmdCapture> {
        if self.broken {
            return Err(ApiError::internal(
                "failed spawning containerized FnCall: Broken pipe (container slot is marked broken)",
            ));
        }

        let (child_in_rd, host_in_wr) = create_pipe_cloexec()?;
        let (host_out_rd, child_out_wr) = create_pipe_cloexec()?;
        let (host_err_rd, child_err_wr) = create_pipe_cloexec()?;
        let (host_st_rd, child_st_wr) = create_pipe_cloexec()?;

        // Stage wrapper scripts into `/tmp` when `env` is non-empty or `shell_cmd` exceeds the
        // inline RPC cap so `/workspace` stays clean and `reset_scratch()` removes temporary files.
        let effective_cmd: String;
        let cmd_bytes = if !env.is_empty() {
            let cmd_path = self.tmp_dir.join(".stratabox_long_cmd.sh");
            tokio::fs::write(&cmd_path, shell_cmd.as_bytes())
                .await
                .map_err(|e| ApiError::internal(e.to_string()))?;
            let wrapper_path = self.tmp_dir.join(".stratabox_env_wrapper.sh");
            let in_ctr_cmd = self.in_container_tmp_dir.join(".stratabox_long_cmd.sh");
            let wrapper = render_fncall_env_wrapper(env, &in_ctr_cmd.to_string_lossy());
            tokio::fs::write(&wrapper_path, wrapper.as_bytes())
                .await
                .map_err(|e| ApiError::internal(e.to_string()))?;
            let in_ctr_wrapper = self.in_container_tmp_dir.join(".stratabox_env_wrapper.sh");
            effective_cmd = format!("/bin/sh {}", in_ctr_wrapper.to_string_lossy());
            effective_cmd.as_bytes()
        } else if shell_cmd.len() <= MAX_INLINE_CMD_BYTES {
            shell_cmd.as_bytes()
        } else {
            let script_path = self.tmp_dir.join(".stratabox_long_cmd.sh");
            tokio::fs::write(&script_path, shell_cmd.as_bytes())
                .await
                .map_err(|e| ApiError::internal(e.to_string()))?;
            let in_ctr_script = self.in_container_tmp_dir.join(".stratabox_long_cmd.sh");
            effective_cmd = format!("/bin/sh {}", in_ctr_script.to_string_lossy());
            effective_cmd.as_bytes()
        };

        let cuda_bytes = gpu_lease.cuda_visible_devices.as_bytes();
        let mode_bytes = gpu_lease.allocation_mode.as_bytes();
        let mut payload = Vec::with_capacity(cuda_bytes.len() + mode_bytes.len() + cmd_bytes.len());
        payload.extend_from_slice(cuda_bytes);
        payload.extend_from_slice(mode_bytes);
        payload.extend_from_slice(cmd_bytes);

        let hdr = SlotRpcHeader {
            op: SLOT_OP_SPAWN_CMD,
            gpu_detected: u8::from(gpu_lease.hardware_detected),
            cuda_len: cuda_bytes.len() as u16,
            mode_len: mode_bytes.len() as u16,
            cmd_len: cmd_bytes.len() as u16,
            target_pgid: 0,
        };

        let fds = [
            child_in_rd.as_raw_fd(),
            child_out_wr.as_raw_fd(),
            child_err_wr.as_raw_fd(),
            child_st_wr.as_raw_fd(),
        ];
        let reply = match send_slot_rpc_blocking(self.ctrl_sock.as_raw_fd(), &hdr, &payload, &fds) {
            Ok(r) => r,
            Err(rpc_err) => {
                if matches!(rpc_err, SlotRpcError::CtrlBroken(_)) {
                    self.broken = true;
                }
                let e = rpc_err.into_io_error();
                return Err(ApiError::internal(format!(
                    "failed spawning containerized FnCall: {e}"
                )));
            }
        };

        drop(child_in_rd);
        drop(child_out_wr);
        drop(child_err_wr);
        drop(child_st_wr);

        if let Some(data) = stdin_data {
            let owned = data.as_bytes().to_vec();
            let mut in_file = tokio::fs::File::from_std(std::fs::File::from(host_in_wr));
            tokio::spawn(async move {
                let _ = in_file.write_all(&owned).await;
                let _ = in_file.shutdown().await;
            });
        } else {
            drop(host_in_wr);
        }

        let out_file = tokio::fs::File::from_std(std::fs::File::from(host_out_rd));
        let err_file = tokio::fs::File::from_std(std::fs::File::from(host_err_rd));
        let mut st_file = tokio::fs::File::from_std(std::fs::File::from(host_st_rd));

        let out_task = tokio::spawn(read_capped_stream(out_file, max_output_bytes));
        let err_task = tokio::spawn(read_capped_stream(err_file, max_output_bytes));

        let status_fut = async {
            let mut code_buf = [0u8; 4];
            st_file.read_exact(&mut code_buf).await?;
            Ok::<i32, io::Error>(i32::from_le_bytes(code_buf))
        };

        match tokio::time::timeout(Duration::from_millis(timeout_ms), status_fut).await {
            Ok(Ok(exit_code)) => {
                let (out_bytes, out_trunc) = out_task.await.unwrap_or_default();
                let (err_bytes, err_trunc) = err_task.await.unwrap_or_default();
                self.kill_in_ns_pgid(reply.in_ns_pgid);
                Ok(CmdCapture {
                    exit_code,
                    stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
                    stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
                    truncated: out_trunc || err_trunc,
                })
            }
            Ok(Err(eof)) => {
                let (out_bytes, out_trunc) = out_task.await.unwrap_or_default();
                let (err_bytes, err_trunc) = err_task.await.unwrap_or_default();
                self.kill_in_ns_pgid(reply.in_ns_pgid);
                if self.broken {
                    return Err(ApiError::internal(format!(
                        "FnCall container slot PID 1 died during execution: {eof}"
                    )));
                }
                Ok(CmdCapture {
                    exit_code: -1,
                    stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
                    stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
                    truncated: out_trunc || err_trunc,
                })
            }
            Err(_) => {
                self.kill_in_ns_pgid(reply.in_ns_pgid);
                let _ = out_task.await;
                let _ = err_task.await;
                Err(ApiError::timeout(format!(
                    "FnCall command exceeded timeout ({timeout_ms}ms)"
                )))
            }
        }
    }
}

async fn read_capped_stream<R: AsyncRead + Unpin>(mut reader: R, cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(cap.min(64 * 1024));
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                let rem = cap.saturating_sub(out.len());
                if rem > 0 {
                    let take = rem.min(n);
                    out.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (out, truncated)
}
