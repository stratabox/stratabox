//! Interleaved stress, RAII `PausingGuard` abort/error rollback, and stalled connect timeout tests.

use super::{test_config, PauseRaceRuntime};
use crate::EdgeDaemon;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::{
    ApiError, BackendKind, CreateSandboxRequest, ErrorCode, ExecRequest, MockStorageProvider,
    SandboxState,
};

#[tokio::test]
async fn pause_race_4_high_frequency_auto_pause_exec_and_health_check_stress_loop() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-prace-4");
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;

    let runtime = Arc::new(PauseRaceRuntime::new());
    runtime.pause_delay_ms.store(12, Ordering::Release);
    let edge = EdgeDaemon::with_host_probe(
        cfg,
        Arc::new(MockStorageProvider::default()),
        runtime.clone(),
        Arc::new(crate::MockHostResourceProbe::healthy()),
    );

    let sbx = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            idle_auto_pause_ms: Some(1),
            ttl_running_stop: 60,
            ttl_max_lifetime: 300,
            ..Default::default()
        })
        .await
        .unwrap();
    let id = sbx.sandbox_id.as_str().to_string();

    for round in 0..25usize {
        tokio::time::sleep(Duration::from_millis(3)).await;

        let edge_r = edge.clone();
        let edge_h = edge.clone();
        let edge_e1 = edge.clone();
        let edge_e2 = edge.clone();
        let id_e1 = id.clone();
        let id_e2 = id.clone();

        let (stopped, failed, res1, res2) = tokio::join!(
            edge_r.reap_expired_once(),
            edge_h.check_health_once(),
            async move {
                tokio::time::sleep(Duration::from_millis((round % 5) as u64)).await;
                edge_e1
                    .exec(
                        &id_e1,
                        ExecRequest {
                            cmd: format!("echo stress-{round}-a"),
                            ..Default::default()
                        },
                    )
                    .await
            },
            async move {
                tokio::time::sleep(Duration::from_millis(((round + 2) % 6) as u64)).await;
                edge_e2
                    .exec(
                        &id_e2,
                        ExecRequest {
                            cmd: format!("echo stress-{round}-b"),
                            ..Default::default()
                        },
                    )
                    .await
            },
        );

        assert_eq!(stopped, 0);
        assert_eq!(
            failed, 0,
            "health check must never falsely mark Failed on round {round}"
        );
        let r1 = res1.unwrap_or_else(|e| panic!("round {round} exec-a failed: {e}"));
        let r2 = res2.unwrap_or_else(|e| panic!("round {round} exec-b failed: {e}"));
        assert_eq!(r1.stdout, format!("stress-{round}-a\n"));
        assert_eq!(r2.stdout, format!("stress-{round}-b\n"));
        assert_ne!(
            edge.get_sandbox(&id).unwrap().state,
            SandboxState::Failed,
            "sandbox must never enter Failed state on round {round}"
        );
    }

    assert!(
        runtime.pause_calls.load(Ordering::Acquire) > 0,
        "stress loop should exercise auto-pause transitions"
    );

    edge.stop_sandbox(&id).await.unwrap();
}

#[tokio::test]
async fn pause_race_5_pause_error_and_future_abort_clean_pausing_flag_via_raii() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-prace-5");
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;

    let runtime = Arc::new(PauseRaceRuntime::new());
    let edge = EdgeDaemon::with_host_probe(
        cfg,
        Arc::new(MockStorageProvider::default()),
        runtime.clone(),
        Arc::new(crate::MockHostResourceProbe::healthy()),
    );

    let sbx = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            idle_auto_pause_ms: Some(5),
            ..Default::default()
        })
        .await
        .unwrap();
    let id = sbx.sandbox_id.as_str().to_string();
    let rec = edge.get_record_for_test(&sbx.sandbox_id).unwrap();

    // Case A: non-fatal `runtime.pause()` error clears `pausing` via `PausingGuard` and unblocks queued exec.
    runtime.block_pause.store(true, Ordering::Release);
    *runtime.pause_error.lock() = Some(ApiError::internal("transient snapshot io error"));

    let edge_p = edge.clone();
    let id_p = id.clone();
    let pause_task = tokio::spawn(async move { edge_p.pause_sandbox(&id_p).await });
    tokio::time::timeout(Duration::from_secs(5), runtime.pause_entered.notified())
        .await
        .unwrap();
    assert!(rec.is_pausing());

    let edge_e = edge.clone();
    let id_e = id.clone();
    let queued_exec = tokio::spawn(async move {
        edge_e
            .exec(
                &id_e,
                ExecRequest {
                    cmd: "echo after-pause-err".into(),
                    ..Default::default()
                },
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(!queued_exec.is_finished());

    runtime.release_pause.notify_one();
    let pause_err = tokio::time::timeout(Duration::from_secs(5), pause_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(pause_err.code, ErrorCode::Internal);
    assert!(
        !rec.is_pausing(),
        "PausingGuard must clear pausing flag on runtime.pause() error"
    );

    let exec_resp = tokio::time::timeout(Duration::from_secs(5), queued_exec)
        .await
        .expect("queued exec must unblock after failed pause")
        .unwrap()
        .unwrap();
    assert_eq!(exec_resp.stdout, "after-pause-err\n");
    assert!(!exec_resp.auto_resumed);
    assert_eq!(edge.get_sandbox(&id).unwrap().state, SandboxState::Running);

    // Case B: `auto_pause_if_idle` future aborted mid-`runtime.pause()`.
    tokio::time::sleep(Duration::from_millis(15)).await;
    runtime.block_pause.store(true, Ordering::Release);
    let edge_reap = edge.clone();
    let reap_task = tokio::spawn(async move { edge_reap.reap_expired_once().await });
    tokio::time::timeout(Duration::from_secs(5), runtime.pause_entered.notified())
        .await
        .unwrap();
    assert!(rec.is_pausing());

    reap_task.abort();
    let _ = reap_task.await;

    assert!(
        !rec.is_pausing(),
        "PausingGuard Drop must clear pausing flag when future is aborted"
    );
    let after_abort = tokio::time::timeout(
        Duration::from_secs(5),
        edge.exec(
            &id,
            ExecRequest {
                cmd: "echo alive-after-abort".into(),
                ..Default::default()
            },
        ),
    )
    .await
    .expect("subsequent exec must not hang after aborted pause")
    .unwrap();
    assert_eq!(after_abort.stdout, "alive-after-abort\n");

    // Case C: manual `pause_sandbox` future aborted while awaiting `wait_ops_drained()`.
    rec.clear_idle_streams();
    runtime.block_next_connect.store(true, Ordering::Release);
    let edge_inflight = edge.clone();
    let id_inflight = id.clone();
    let inflight_exec = tokio::spawn(async move {
        edge_inflight
            .exec(
                &id_inflight,
                ExecRequest {
                    cmd: "echo inflight-cancel-drain".into(),
                    ..Default::default()
                },
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), runtime.connect_entered.notified())
        .await
        .unwrap();

    let edge_p_abort = edge.clone();
    let id_p_abort = id.clone();
    let draining_pause = tokio::spawn(async move { edge_p_abort.pause_sandbox(&id_p_abort).await });
    for _ in 0..100 {
        if rec.is_pausing() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(rec.is_pausing());

    draining_pause.abort();
    let _ = draining_pause.await;
    assert!(
        !rec.is_pausing(),
        "PausingGuard Drop must clear pausing flag when aborted during wait_ops_drained()"
    );

    runtime.release_connect.notify_one();
    let ok_inflight = tokio::time::timeout(Duration::from_secs(5), inflight_exec)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(ok_inflight.stdout, "inflight-cancel-drain\n");

    let ok_followup = tokio::time::timeout(
        Duration::from_secs(5),
        edge.exec(
            &id,
            ExecRequest {
                cmd: "echo followup-ok".into(),
                ..Default::default()
            },
        ),
    )
    .await
    .expect("followup exec must not hang after aborted draining pause")
    .unwrap();
    assert_eq!(ok_followup.stdout, "followup-ok\n");

    edge.stop_sandbox(&id).await.unwrap();
}

#[tokio::test]
async fn stalled_connect_aether_respects_rpc_timeout_and_preserves_live_sandbox() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-connect-timeout");
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;

    let runtime = Arc::new(PauseRaceRuntime::new());
    let edge = EdgeDaemon::with_host_probe(
        cfg,
        Arc::new(MockStorageProvider::default()),
        runtime.clone(),
        Arc::new(crate::MockHostResourceProbe::healthy()),
    );

    let sbx = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            ..Default::default()
        })
        .await
        .unwrap();
    let id = sbx.sandbox_id.as_str().to_string();
    let rec = edge.get_record_for_test(&sbx.sandbox_id).unwrap();
    rec.clear_idle_streams();

    runtime.block_next_connect.store(true, Ordering::Release);

    let started = std::time::Instant::now();
    let err = edge
        .send_aether_rpc(
            &rec,
            stratabox_proto::rpc::AetherRpcRequest::Exec(ExecRequest {
                cmd: "echo stalled-connect".into(),
                timeout_ms: 100,
                ..Default::default()
            }),
            Duration::from_millis(120),
        )
        .await
        .expect_err("stalled connect_aether must time out within rpc_timeout");

    let elapsed = started.elapsed();
    assert_eq!(err.code, ErrorCode::Timeout);
    assert!(
        err.message.contains("aether RPC timed out"),
        "unexpected timeout message: {}",
        err.message
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "expected prompt timeout near 120ms, took {elapsed:?}"
    );
    assert_eq!(
        edge.get_sandbox(&id).unwrap().state,
        SandboxState::Running,
        "connect timeout on a live sandbox must not mark it Failed"
    );

    let ok = edge
        .exec(
            &id,
            ExecRequest {
                cmd: "echo recovered-after-connect-timeout".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(ok.stdout, "recovered-after-connect-timeout\n");

    edge.stop_sandbox(&id).await.unwrap();
}
