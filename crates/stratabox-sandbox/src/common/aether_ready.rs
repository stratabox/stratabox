//! Shared `AetherRpcRequest::Ping` -> `AetherRpcResponse::Pong` readiness poller used by
//! Container UDS, Firecracker vsock UDS, and QEMU/KVM `AF_VSOCK` boot/restore flows.

use std::future::Future;
use std::io;
use std::time::{Duration, Instant};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::rpc::{
    read_rpc_response, write_rpc_request, AetherRpcRequest, AetherRpcResponse,
};
use tokio::io::{AsyncRead, AsyncWrite};

/// Poll `connect_fn` until an initial `AetherRpcRequest::Ping` returns `AetherRpcResponse::Pong`,
/// checking `check_alive` on every iteration and bounding each RPC round-trip by `step_cap`.
pub(crate) async fn wait_for_aether_ping_ready<S, CheckAlive, ConnectFn, ConnectFut>(
    timeout_ms: u64,
    poll_interval: Duration,
    step_cap: Duration,
    initial_reason: &str,
    timeout_prefix: &str,
    mut check_alive: CheckAlive,
    mut connect_fn: ConnectFn,
) -> ApiResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    CheckAlive: FnMut(&str) -> ApiResult<()>,
    ConnectFn: FnMut(Duration) -> ConnectFut,
    ConnectFut: Future<Output = Option<io::Result<S>>>,
{
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut last_err = String::from(initial_reason);

    while Instant::now() < deadline {
        check_alive(&last_err)?;

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let step_timeout = remaining.min(step_cap);

        if let Some(conn_res) = connect_fn(step_timeout).await {
            match conn_res {
                Ok(mut stream) => {
                    let rpc_timeout = deadline
                        .saturating_duration_since(Instant::now())
                        .min(step_cap);
                    if rpc_timeout.is_zero() {
                        break;
                    }
                    match tokio::time::timeout(rpc_timeout, async {
                        write_rpc_request(&mut stream, 1, AetherRpcRequest::Ping).await?;
                        read_rpc_response(&mut stream).await
                    })
                    .await
                    {
                        Ok(Ok(Some(frame))) => match frame.response {
                            AetherRpcResponse::Pong { .. } => return Ok(()),
                            other => {
                                last_err = format!("unexpected Ping reply: {other:?}");
                            }
                        },
                        Ok(Ok(None)) => {
                            last_err = "EOF on initial Ping".into();
                        }
                        Ok(Err(e)) => {
                            last_err = format!("RPC decode error on Ping: {e}");
                        }
                        Err(_) => {
                            last_err = "Ping timed out".into();
                        }
                    }
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
        }

        tokio::time::sleep(poll_interval).await;
    }

    Err(ApiError::timeout(format!(
        "timed out after {timeout_ms}ms waiting for {timeout_prefix}: {last_err}"
    )))
}
