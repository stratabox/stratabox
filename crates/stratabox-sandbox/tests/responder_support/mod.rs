//! Subcommand request handlers (`Exec`, `FileOp`, and `HttpProxy`) for `responder_bin`.

use crate::SessionState;
use dashmap::DashMap;
use std::collections::BTreeMap;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant, UNIX_EPOCH};
use stratabox_proto::error::ApiError;
use stratabox_proto::models::{
    BatchFileWriteResponse, ExecRequest, ExecResponse, FileDeleteResponse, FileEntry,
    FileListResponse, FileReadResponse, FileStatResponse, FileWriteResponse, HttpProxyRequest,
    HttpProxyResponse, ListModifiedFilesResponse,
};
use stratabox_proto::rpc::{AetherRpcResponse, FileOpRequest, FileOpResponse};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;

pub(crate) async fn handle_exec(
    sessions: &DashMap<String, SessionState>,
    exec: ExecRequest,
) -> AetherRpcResponse {
    let mut sess = sessions.entry(exec.session_id.clone()).or_default().clone();
    if let Some(cwd) = &exec.cwd {
        sess.cwd = Some(cwd.clone());
    }
    for (k, v) in &exec.env {
        sess.env.insert(k.clone(), v.clone());
    }
    sessions.insert(exec.session_id.clone(), sess.clone());

    let started = Instant::now();
    // Prefer read-only platform shells (`/.stratabox/bin/bash`, `/.stratabox/bin/sh`) first so
    // replacing `/bin/bash` inside the sandbox cannot hijack command execution.
    let shell = if PathBuf::from("/.stratabox/bin/bash").exists() {
        "/.stratabox/bin/bash"
    } else if PathBuf::from("/.stratabox/bin/sh").exists() {
        "/.stratabox/bin/sh"
    } else if PathBuf::from("/bin/sh").exists() {
        "/bin/sh"
    } else {
        "/bin/bash"
    };

    let default_user =
        std::env::var("STRATABOX_DEFAULT_EXEC_USER").unwrap_or_else(|_| "root".to_string());
    let target_user = exec.user.as_deref().unwrap_or(&default_user);
    let resolved_ugid = resolve_uid_gid(target_user);

    let mut cmd = Command::new(shell);
    cmd.args(["-c", &exec.cmd])
        .stdin(if exec.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(cwd) = &sess.cwd {
        cmd.current_dir(cwd);
    }
    if let Some((uid, _, ref home)) = resolved_ugid {
        if uid != 0 && !sess.env.contains_key("HOME") {
            cmd.env("HOME", home);
        }
    }
    for (k, v) in &sess.env {
        cmd.env(k, v);
    }

    let ugid_pair = resolved_ugid.map(|(u, g, _)| (u, g));
    unsafe {
        cmd.pre_exec(move || {
            let _ = libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);
            let _ = libc::setpgid(0, 0);
            if let Some((uid, gid)) = ugid_pair {
                if uid != 0 || gid != 0 {
                    let _ = libc::setgroups(0, std::ptr::null());
                    if libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
            }
            Ok(())
        });
    }

    if exec.background {
        match cmd
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .stdin(Stdio::null())
            .spawn()
        {
            Ok(child) => {
                let bg_pid = child.id();
                return AetherRpcResponse::Exec(ExecResponse {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                    truncated: false,
                    duration_ms: started.elapsed().as_millis() as u64,
                    replayed_from_log: false,
                    background_pid: bg_pid,
                    auto_resumed: false,
                    auto_resume_ms: 0,
                });
            }
            Err(e) => return AetherRpcResponse::Error(ApiError::internal(e.to_string())),
        }
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return AetherRpcResponse::Error(ApiError::internal(e.to_string())),
    };
    let pgid = child.id().unwrap_or(0) as i32;

    if let (Some(stdin_str), Some(mut child_in)) = (exec.stdin, child.stdin.take()) {
        tokio::spawn(async move {
            let _ = child_in.write_all(stdin_str.as_bytes()).await;
            let _ = child_in.shutdown().await;
        });
    }

    let cap = exec.max_output_bytes.max(1);
    let out_pipe = child.stdout.take().unwrap();
    let err_pipe = child.stderr.take().unwrap();
    let out_task = tokio::spawn(read_capped(out_pipe, cap));
    let err_task = tokio::spawn(read_capped(err_pipe, cap));

    let timeout_ms = exec.timeout_ms.max(50);
    match tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait()).await {
        Ok(Ok(status)) => {
            let (out_b, out_t) = out_task.await.unwrap_or_default();
            let (err_b, err_t) = err_task.await.unwrap_or_default();
            AetherRpcResponse::Exec(ExecResponse {
                exit_code: status.code().unwrap_or(-1),
                stdout: String::from_utf8_lossy(&out_b).into_owned(),
                stderr: String::from_utf8_lossy(&err_b).into_owned(),
                truncated: out_t || err_t,
                duration_ms: started.elapsed().as_millis() as u64,
                replayed_from_log: false,
                background_pid: None,
                auto_resumed: false,
                auto_resume_ms: 0,
            })
        }
        Ok(Err(e)) => AetherRpcResponse::Error(ApiError::internal(e.to_string())),
        Err(_) => {
            if pgid > 1 {
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                    libc::kill(pgid, libc::SIGKILL);
                }
            }
            let _ = child.wait().await;
            AetherRpcResponse::Error(ApiError::timeout(format!(
                "exec exceeded timeout ({timeout_ms}ms)"
            )))
        }
    }
}

async fn read_capped<R: AsyncRead + Unpin>(mut r: R, cap: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut trunc = false;
    let mut chunk = [0u8; 4096];
    while let Ok(n) = r.read(&mut chunk).await {
        if n == 0 {
            break;
        }
        let rem = cap.saturating_sub(buf.len());
        if rem > 0 {
            let take = rem.min(n);
            buf.extend_from_slice(&chunk[..take]);
            if take < n {
                trunc = true;
            }
        } else {
            trunc = true;
        }
    }
    (buf, trunc)
}

pub(crate) async fn handle_file_op(fop: FileOpRequest) -> AetherRpcResponse {
    match fop {
        FileOpRequest::Write(w) => {
            let bytes = match w.decode_bytes() {
                Ok(b) => b,
                Err(e) => {
                    return AetherRpcResponse::Error(ApiError::invalid_argument(e.to_string()))
                }
            };
            let p = PathBuf::from(&w.path);
            if w.create_dirs {
                if let Some(parent) = p.parent() {
                    let _ = tokio::fs::create_dir_all(parent).await;
                }
            }
            if let Err(e) = tokio::fs::write(&p, &bytes).await {
                return AetherRpcResponse::Error(ApiError::internal(e.to_string()));
            }
            if let Some(mode) = w.mode {
                let _ = tokio::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).await;
            }
            AetherRpcResponse::FileOp(FileOpResponse::Write(FileWriteResponse {
                path: w.path,
                bytes_written: bytes.len() as u64,
            }))
        }
        FileOpRequest::Read(r) => match tokio::fs::read(&r.path).await {
            Ok(bytes) => {
                let start = (r.offset.unwrap_or(0) as usize).min(bytes.len());
                let slice = &bytes[start..];
                let (final_slice, trunc) = match r.max_bytes {
                    Some(m) if slice.len() > m => (&slice[..m], true),
                    _ => (slice, false),
                };
                AetherRpcResponse::FileOp(FileOpResponse::Read(FileReadResponse::from_bytes(
                    r.path,
                    final_slice,
                    trunc,
                )))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                AetherRpcResponse::Error(ApiError::not_found(e.to_string()))
            }
            Err(e) => AetherRpcResponse::Error(ApiError::internal(e.to_string())),
        },
        FileOpRequest::List(l) => match tokio::fs::read_dir(&l.path).await {
            Ok(mut rd) => {
                let mut entries = Vec::new();
                while let Ok(Some(ent)) = rd.next_entry().await {
                    if let Ok(meta) = ent.metadata().await {
                        let name = ent.file_name().to_string_lossy().into_owned();
                        let modified_at_ms = meta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map(|d| d.as_millis() as u64)
                            .unwrap_or(0);
                        entries.push(FileEntry {
                            path: ent.path().to_string_lossy().into_owned(),
                            name,
                            is_dir: meta.is_dir(),
                            is_symlink: meta.file_type().is_symlink(),
                            size_bytes: meta.len(),
                            mode: meta.mode(),
                            modified_at_ms,
                        });
                    }
                }
                AetherRpcResponse::FileOp(FileOpResponse::List(FileListResponse {
                    path: l.path,
                    entries,
                }))
            }
            Err(e) => AetherRpcResponse::Error(ApiError::not_found(e.to_string())),
        },
        FileOpRequest::Stat(s) => match tokio::fs::symlink_metadata(&s.path).await {
            Ok(meta) => {
                let modified_at_ms = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                AetherRpcResponse::FileOp(FileOpResponse::Stat(FileStatResponse {
                    path: s.path,
                    exists: true,
                    is_dir: meta.is_dir(),
                    is_file: meta.is_file(),
                    is_symlink: meta.file_type().is_symlink(),
                    size_bytes: meta.len(),
                    mode: meta.mode(),
                    uid: meta.uid(),
                    gid: meta.gid(),
                    modified_at_ms,
                }))
            }
            Err(_) => AetherRpcResponse::FileOp(FileOpResponse::Stat(FileStatResponse {
                path: s.path,
                exists: false,
                is_dir: false,
                is_file: false,
                is_symlink: false,
                size_bytes: 0,
                mode: 0,
                uid: 0,
                gid: 0,
                modified_at_ms: 0,
            })),
        },
        FileOpRequest::Delete(d) => {
            let res = if d.recursive {
                tokio::fs::remove_dir_all(&d.path).await
            } else {
                tokio::fs::remove_file(&d.path).await
            };
            AetherRpcResponse::FileOp(FileOpResponse::Delete(FileDeleteResponse {
                path: d.path,
                deleted: res.is_ok(),
            }))
        }
        FileOpRequest::BatchWrite(bw) => {
            let mut files_written = 0usize;
            let mut bytes_written = 0u64;
            for w in bw.files {
                let bytes = match w.decode_bytes() {
                    Ok(b) => b,
                    Err(e) => {
                        return AetherRpcResponse::Error(ApiError::invalid_argument(e.to_string()));
                    }
                };
                let p = PathBuf::from(&w.path);
                if w.create_dirs {
                    if let Some(parent) = p.parent() {
                        let _ = tokio::fs::create_dir_all(parent).await;
                    }
                }
                if let Err(e) = tokio::fs::write(&p, &bytes).await {
                    return AetherRpcResponse::Error(ApiError::internal(e.to_string()));
                }
                if let Some(mode) = w.mode {
                    let _ =
                        tokio::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).await;
                }
                files_written += 1;
                bytes_written = bytes_written.saturating_add(bytes.len() as u64);
            }
            AetherRpcResponse::FileOp(FileOpResponse::BatchWrite(BatchFileWriteResponse {
                files_written,
                bytes_written,
            }))
        }
        FileOpRequest::ListModified { .. } => AetherRpcResponse::FileOp(
            FileOpResponse::ModifiedFiles(ListModifiedFilesResponse::default()),
        ),
    }
}

pub(crate) async fn handle_http_proxy(req: HttpProxyRequest) -> AetherRpcResponse {
    // Minimal HTTP/1.1 client over Tokio TCP, ignoring host proxy environment variables.
    let stripped = req.url.strip_prefix("http://").unwrap_or(req.url.as_str());
    let (host_port, path) = match stripped.split_once('/') {
        Some((hp, rest)) => (hp, format!("/{rest}")),
        None => (stripped, "/".to_string()),
    };
    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };

    let body = match req.decode_body() {
        Ok(b) => b.unwrap_or_default(),
        Err(e) => return AetherRpcResponse::Error(ApiError::invalid_argument(e.to_string())),
    };

    let fut = async {
        let mut stream = TcpStream::connect(&addr).await?;
        let mut head = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
            req.method,
            path,
            host_port,
            body.len()
        );
        for (k, v) in &req.headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).await?;
        if !body.is_empty() {
            stream.write_all(&body).await?;
        }
        stream.flush().await?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await?;
        Ok::<Vec<u8>, io::Error>(raw)
    };

    let raw = match tokio::time::timeout(Duration::from_millis(req.timeout_ms.max(100)), fut).await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return AetherRpcResponse::Error(ApiError::sandbox_failed(e.to_string())),
        Err(_) => return AetherRpcResponse::Error(ApiError::timeout("http proxy timeout")),
    };

    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let header_text = String::from_utf8_lossy(&raw[..sep]);
    let resp_body = if sep + 4 <= raw.len() {
        &raw[sep + 4..]
    } else {
        &[][..]
    };
    let mut lines = header_text.lines();
    let status_line = lines.next().unwrap_or("HTTP/1.1 502 Bad Gateway");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_string(), v.trim().to_string());
        }
    }

    AetherRpcResponse::HttpProxy(HttpProxyResponse::from_parts(status, headers, resp_body))
}

fn resolve_uid_gid(user: &str) -> Option<(u32, u32, String)> {
    let trimmed = user.trim();
    if trimmed.is_empty() || trimmed == "root" || trimmed == "0" {
        return Some((0, 0, "/root".to_string()));
    }
    if trimmed == "nobody" {
        return Some((65534, 65534, "/tmp".to_string()));
    }
    if let Some((u_s, g_s)) = trimmed.split_once(':') {
        if let (Ok(u), Ok(g)) = (u_s.parse::<u32>(), g_s.parse::<u32>()) {
            return Some((u, g, "/tmp".to_string()));
        }
    }
    if let Ok(u) = trimmed.parse::<u32>() {
        return Some((u, u, "/tmp".to_string()));
    }
    if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 6 && parts[0] == trimmed {
                if let (Ok(u), Ok(g)) = (parts[2].parse::<u32>(), parts[3].parse::<u32>()) {
                    return Some((u, g, parts[5].to_string()));
                }
            }
        }
    }
    None
}
