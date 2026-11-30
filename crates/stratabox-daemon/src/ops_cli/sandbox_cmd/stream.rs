//! Real-time interactive streaming runner (`stratabox run -i`) over `stream/start`,
//! `stream/input`, `stream/poll`, and `stream/kill`.

use super::args::{parse_env_pairs, SandboxRunArgs};
use super::client::EndpointClient;
use crate::ops_cli::args::{join_exec_command, normalize_exit_code};
use anyhow::{bail, Context, Result};
use nix::libc;
use std::io::{IsTerminal, Write as _};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use stratabox_proto::constants::DEFAULT_MAX_STDOUT_BYTES;
use stratabox_proto::models::{
    StreamChannel, StreamFrame, StreamInputRequest, StreamKillRequest, StreamPollRequest,
    StreamStartRequest,
};
use tokio::sync::mpsc;

const STDIN_CHUNK_BYTES: usize = 4096;
const POLL_WAIT_MS: u64 = 200;

enum StdinEvent {
    Chunk(Vec<u8>),
    Eof,
}

/// Spawn a non-blocking OS reader thread polling `STDIN_FILENO` with a 50ms timeout so it stops
/// cleanly as soon as `stop_flag` is set without ever wedging Tokio runtime teardown.
fn spawn_host_stdin_reader(stop_flag: Arc<AtomicBool>) -> mpsc::UnboundedReceiver<StdinEvent> {
    let (tx, rx) = mpsc::unbounded_channel();
    let _ = std::thread::Builder::new()
        .name("stratabox-cli-stdin".to_string())
        .spawn(move || {
            let mut buf = [0u8; STDIN_CHUNK_BYTES];
            while !stop_flag.load(Ordering::Acquire) {
                let mut pfd = libc::pollfd {
                    fd: libc::STDIN_FILENO,
                    events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                    revents: 0,
                };
                // SAFETY: `pfd` is a valid stack `pollfd` for `STDIN_FILENO`.
                let rc = unsafe { libc::poll(&mut pfd as *mut libc::pollfd, 1, 50) };
                if rc == 0 {
                    continue;
                }
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    let _ = tx.send(StdinEvent::Eof);
                    break;
                }
                if (pfd.revents & libc::POLLNVAL) != 0 {
                    let _ = tx.send(StdinEvent::Eof);
                    break;
                }

                // SAFETY: `buf` is a valid mutable stack buffer of `STDIN_CHUNK_BYTES` bytes.
                let n = unsafe {
                    libc::read(
                        libc::STDIN_FILENO,
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n == 0 {
                    let _ = tx.send(StdinEvent::Eof);
                    break;
                }
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) {
                        continue;
                    }
                    let _ = tx.send(StdinEvent::Eof);
                    break;
                }

                let chunk = buf[..(n as usize)].to_vec();
                if tx.send(StdinEvent::Chunk(chunk)).is_err() {
                    break;
                }
            }
        });
    rx
}

fn render_stream_frames(
    frames: &[StreamFrame],
    after_seq: &mut Option<u64>,
    exit_code: &mut Option<i32>,
) -> Result<()> {
    for frame in frames {
        *after_seq = Some(after_seq.map_or(frame.seq, |prev| prev.max(frame.seq)));
        match frame.channel {
            StreamChannel::Stdout => {
                if let Some(bytes) = frame
                    .decode_data()
                    .context("invalid base64 in stream stdout frame")?
                {
                    if !bytes.is_empty() {
                        let mut stdout = std::io::stdout().lock();
                        let _ = stdout.write_all(&bytes);
                        let _ = stdout.flush();
                    }
                }
            }
            StreamChannel::Stderr | StreamChannel::Error => {
                if let Some(bytes) = frame
                    .decode_data()
                    .context("invalid base64 in stream stderr frame")?
                {
                    if !bytes.is_empty() {
                        let mut stderr = std::io::stderr().lock();
                        let _ = stderr.write_all(&bytes);
                        let _ = stderr.flush();
                    }
                }
            }
            StreamChannel::Exit => {
                if let Some(code) = frame.exit_code {
                    *exit_code = Some(code);
                }
            }
            StreamChannel::Stdin => {}
        }
    }
    Ok(())
}

pub(crate) async fn wait_for_interrupt_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut sigterm) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
        }
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

/// Run a real-time interactive session inside `sandbox_id` (`-i, --interactive`), forwarding
/// host `stdin` chunks + `EOF` and streaming `Stdout` / `Stderr` chunks live until completion or `Ctrl-C`.
pub(crate) async fn run_interactive_stream(
    client: Arc<EndpointClient>,
    sandbox_id: &str,
    args: &SandboxRunArgs,
) -> Result<i32> {
    let cmd_str = if args.cmd.is_empty() {
        "/bin/sh".to_string()
    } else {
        join_exec_command(&args.cmd)
    };
    let env = parse_env_pairs(&args.create.env_vars)?;

    let start_req = StreamStartRequest {
        session_id: args.session_id.clone(),
        cmd: cmd_str,
        cwd: args.cwd.clone(),
        env,
        user: Some(args.create.user.clone()),
        pty: std::io::stdin().is_terminal(),
        max_output_bytes: DEFAULT_MAX_STDOUT_BYTES,
    };

    let start_resp = client.stream_start(sandbox_id, &start_req).await?;
    let stream_id = start_resp.stream_id;

    let stop_stdin = Arc::new(AtomicBool::new(false));
    let mut stdin_rx = spawn_host_stdin_reader(Arc::clone(&stop_stdin));

    let stdin_client = Arc::clone(&client);
    let stdin_sbx_id = sandbox_id.to_string();
    let stdin_stream_id = stream_id.clone();
    let stdin_forwarder = tokio::spawn(async move {
        while let Some(ev) = stdin_rx.recv().await {
            match ev {
                StdinEvent::Chunk(bytes) => {
                    let req = StreamInputRequest::from_bytes(&stdin_stream_id, &bytes, false);
                    match stdin_client.stream_input(&stdin_sbx_id, &req).await {
                        Ok(resp) if resp.accepted => {}
                        _ => break,
                    }
                }
                StdinEvent::Eof => {
                    let req = StreamInputRequest::from_bytes(&stdin_stream_id, &[], true);
                    let _ = stdin_client.stream_input(&stdin_sbx_id, &req).await;
                    break;
                }
            }
        }
    });

    let mut after_seq: Option<u64> = None;
    let mut exit_code: Option<i32> = None;
    let deadline = Instant::now() + Duration::from_secs(args.timeout_secs.max(1));

    let interrupt_fut = wait_for_interrupt_signal();
    tokio::pin!(interrupt_fut);

    let mut interrupted = false;
    let mut timed_out = false;

    loop {
        let now = Instant::now();
        if now >= deadline {
            timed_out = true;
            break;
        }
        let remaining_ms = deadline.duration_since(now).as_millis() as u64;
        let wait_ms = POLL_WAIT_MS.min(remaining_ms.max(1));

        let poll_req = StreamPollRequest {
            stream_id: stream_id.clone(),
            after_seq,
            wait_ms: Some(wait_ms),
        };

        let poll_started = Instant::now();
        let poll_res = tokio::select! {
            biased;
            _ = &mut interrupt_fut => {
                interrupted = true;
                break;
            }
            res = client.stream_poll(sandbox_id, &poll_req) => res,
        };

        let poll_resp = match poll_res {
            Ok(resp) => resp,
            Err(err) => {
                stop_stdin.store(true, Ordering::Release);
                stdin_forwarder.abort();
                return Err(err);
            }
        };

        render_stream_frames(&poll_resp.frames, &mut after_seq, &mut exit_code)?;
        if poll_resp.done {
            break;
        }

        // Guard against busy-spinning when talking to instant stateless mock servers in tests.
        if poll_resp.frames.is_empty() && poll_started.elapsed() < Duration::from_millis(10) {
            tokio::select! {
                _ = &mut interrupt_fut => {
                    interrupted = true;
                    break;
                }
                _ = tokio::time::sleep(Duration::from_millis(15)) => {}
            }
        }
    }

    stop_stdin.store(true, Ordering::Release);
    stdin_forwarder.abort();

    if interrupted {
        let kill_req = StreamKillRequest {
            stream_id: stream_id.clone(),
            signal: libc::SIGINT,
        };
        let _ = client.stream_kill(sandbox_id, &kill_req).await;
        if let Ok(drain) = client
            .stream_poll(
                sandbox_id,
                &StreamPollRequest {
                    stream_id,
                    after_seq,
                    wait_ms: Some(80),
                },
            )
            .await
        {
            let _ = render_stream_frames(&drain.frames, &mut after_seq, &mut exit_code);
        }
        let code = exit_code.unwrap_or(128 + libc::SIGINT);
        return Ok(i32::from(normalize_exit_code(code)));
    }

    if timed_out {
        let kill_req = StreamKillRequest {
            stream_id,
            signal: libc::SIGKILL,
        };
        let _ = client.stream_kill(sandbox_id, &kill_req).await;
        bail!(
            "interactive stream in sandbox '{sandbox_id}' timed out after {}s",
            args.timeout_secs
        );
    }

    let final_code = exit_code.unwrap_or(0);
    Ok(i32::from(normalize_exit_code(final_code)))
}
