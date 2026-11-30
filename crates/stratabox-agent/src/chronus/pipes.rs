//! Pipe draining, post-exit idle timeouts, state-pipe parsing, and UTF-8 truncation helpers.

use super::stream::InteractiveStream;
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::StreamFrame;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::watch;

const STATE_SENTINEL: &[u8] = b"__STRATABOX_STATE_END__\0";
const MAX_STATE_PIPE_BYTES: usize = 2 * 1024 * 1024;
const POST_EXIT_PIPE_IDLE_MS: u64 = 40;

/// Drain stdout/stderr pipe capturing at most `remaining_budget` bytes while discarding excess
/// output into a fixed buffer so high-volume writers never grow memory or block on a full pipe.
pub(super) async fn drain_pipe_capped<R>(
    mut reader: R,
    remaining_budget: Arc<AtomicUsize>,
    truncated_flag: Arc<AtomicBool>,
    mut leader_done_rx: watch::Receiver<bool>,
) -> Vec<u8>
where
    R: AsyncRead + Unpin,
{
    let mut captured = Vec::new();
    let mut scratch = vec![0u8; 64 * 1024];

    loop {
        let leader_done = *leader_done_rx.borrow();
        let read_res = if leader_done {
            match tokio::time::timeout(
                Duration::from_millis(POST_EXIT_PIPE_IDLE_MS),
                reader.read(&mut scratch),
            )
            .await
            {
                Ok(r) => r,
                Err(_idle_elapsed) => break,
            }
        } else {
            tokio::select! {
                r = reader.read(&mut scratch) => r,
                changed = leader_done_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    continue;
                }
            }
        };

        let n = match read_res {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };

        let mut keep = 0usize;
        let _ = remaining_budget.try_update(Ordering::Relaxed, Ordering::Relaxed, |rem| {
            keep = rem.min(n);
            Some(rem - keep)
        });

        if keep > 0 {
            captured.extend_from_slice(&scratch[..keep]);
        }
        if keep < n {
            truncated_flag.store(true, Ordering::Relaxed);
        }
    }

    captured
}

pub(super) async fn read_state_pipe<R>(
    mut reader: R,
    mut leader_done_rx: watch::Receiver<bool>,
) -> Vec<u8>
where
    R: AsyncRead + Unpin,
{
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];

    loop {
        let leader_done = *leader_done_rx.borrow();
        let read_res = if leader_done {
            match tokio::time::timeout(
                Duration::from_millis(POST_EXIT_PIPE_IDLE_MS),
                reader.read(&mut buf),
            )
            .await
            {
                Ok(r) => r,
                Err(_) => break,
            }
        } else {
            tokio::select! {
                r = reader.read(&mut buf) => r,
                changed = leader_done_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    continue;
                }
            }
        };

        match read_res {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) <= MAX_STATE_PIPE_BYTES {
                    out.extend_from_slice(&buf[..n]);
                } else {
                    break;
                }
                if out.ends_with(STATE_SENTINEL) {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    out
}

pub(super) fn parse_state_payload(
    raw: &[u8],
) -> Option<(String, String, BTreeMap<String, String>)> {
    let body = raw.strip_suffix(STATE_SENTINEL)?;
    let mut parts = body.split(|&b| b == 0);
    let init_pwd = std::str::from_utf8(parts.next()?).ok()?.to_string();
    let final_pwd = std::str::from_utf8(parts.next()?).ok()?.to_string();

    let mut env = BTreeMap::new();
    for entry in parts {
        if entry.is_empty() {
            continue;
        }
        if let Ok(s) = std::str::from_utf8(entry) {
            if let Some((k, v)) = s.split_once('=') {
                if !k.is_empty()
                    && !k.starts_with("__stratabox_")
                    && !k.starts_with("__STRATABOX_")
                {
                    env.insert(k.to_string(), v.to_string());
                }
            }
        }
    }
    Some((init_pwd, final_pwd, env))
}

pub(super) async fn pump_stream_pipe<R>(
    mut reader: R,
    is_stdout: bool,
    stream: Arc<InteractiveStream>,
    mut leader_done_rx: watch::Receiver<bool>,
) where
    R: AsyncRead + Unpin,
{
    let mut scratch = vec![0u8; 16 * 1024];

    loop {
        let leader_done = *leader_done_rx.borrow();
        let read_res = if leader_done {
            match tokio::time::timeout(
                Duration::from_millis(POST_EXIT_PIPE_IDLE_MS),
                reader.read(&mut scratch),
            )
            .await
            {
                Ok(r) => r,
                Err(_) => break,
            }
        } else {
            tokio::select! {
                r = reader.read(&mut scratch) => r,
                changed = leader_done_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    continue;
                }
            }
        };

        let n = match read_res {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };

        let mut pushed = false;
        {
            let mut buf = stream.buffer.lock();
            let remaining = buf.max_output_bytes.saturating_sub(buf.captured_bytes);
            let keep = remaining.min(n);
            if keep > 0 {
                let seq = buf.next_seq;
                buf.next_seq += 1;
                buf.captured_bytes += keep;
                let frame = if is_stdout {
                    StreamFrame::stdout(seq, &scratch[..keep])
                } else {
                    StreamFrame::stderr(seq, &scratch[..keep])
                };
                buf.frames.push(frame);
                pushed = true;
            }
            if keep < n && !buf.truncated {
                buf.truncated = true;
                pushed = true;
            }
        }
        if pushed {
            stream.notify.notify_waiters();
        }
    }
}

pub(super) fn bytes_to_utf8_capped(mut bytes: Vec<u8>, was_truncated: bool) -> String {
    match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(err) => {
            let valid_up_to = err.utf8_error().valid_up_to();
            let error_len = err.utf8_error().error_len();
            bytes = err.into_bytes();
            if was_truncated && error_len.is_none() {
                // Output cap sliced mid-codepoint at the end; trim trailing incomplete UTF-8 bytes
                // so `stdout.len() <= max_output_bytes` holds without appending U+FFFD.
                bytes.truncate(valid_up_to);
                if let Ok(s) = String::from_utf8(bytes) {
                    return s;
                }
                return String::new();
            }
            String::from_utf8_lossy(&bytes).into_owned()
        }
    }
}
