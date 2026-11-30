//! Terminal `SandboxRecord` TTL/cap eviction and `CommandLog` singleflight lock pruning tests.

use super::test_config;
use crate::EdgeDaemon;
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::{
    CreateSandboxRequest, ErrorCode, ExecRequest, MockSandboxRuntime, MockStorageProvider,
    SandboxState,
};

#[tokio::test]
async fn terminal_record_ttl_eviction_and_command_log_cleanup() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-evict-ttl");
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;
    cfg.terminal_record_retention_secs = 60;
    cfg.max_terminal_records = 10;

    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(MockSandboxRuntime::default());
    let edge = EdgeDaemon::with_host_probe(
        cfg,
        storage,
        runtime.clone(),
        Arc::new(crate::MockHostResourceProbe::healthy()),
    );

    let sbx_running = edge
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let sbx_paused = edge
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let sbx_stopped = edge
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let sbx_failed = edge
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();

    for (idx, sbx) in [&sbx_running, &sbx_stopped, &sbx_failed].iter().enumerate() {
        edge.exec(
            sbx.sandbox_id.as_str(),
            ExecRequest {
                cmd: format!("echo step-{idx}"),
                rollout_id: Some("r-evict".into()),
                step_seq: Some(idx as u64 + 1),
                idempotency_key: Some(format!("idem-{idx}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(edge.command_log(&sbx.sandbox_id).unwrap().len(), 1);
        assert_eq!(
            edge.command_log_inflight_lock_count(&sbx.sandbox_id),
            Some(1)
        );
    }

    edge.pause_sandbox(sbx_paused.sandbox_id.as_str())
        .await
        .unwrap();
    edge.stop_sandbox(sbx_stopped.sandbox_id.as_str())
        .await
        .unwrap();

    runtime.kill_abruptly(&sbx_failed.sandbox_id);
    assert_eq!(edge.check_health_once().await, 1);
    assert_eq!(
        edge.get_sandbox(sbx_failed.sandbox_id.as_str())
            .unwrap()
            .state,
        SandboxState::Failed
    );

    let running_rec = edge.get_record_for_test(&sbx_running.sandbox_id).unwrap();
    let paused_rec = edge.get_record_for_test(&sbx_paused.sandbox_id).unwrap();
    let stopped_rec = edge.get_record_for_test(&sbx_stopped.sandbox_id).unwrap();
    let failed_rec = edge.get_record_for_test(&sbx_failed.sandbox_id).unwrap();

    assert!(running_rec.terminal_since_ms().is_none());
    assert!(paused_rec.terminal_since_ms().is_none());
    let stopped_ts = stopped_rec
        .terminal_since_ms()
        .expect("stopped terminal_since_ms");
    let failed_ts = failed_rec
        .terminal_since_ms()
        .expect("failed terminal_since_ms");
    let base_ts = stopped_ts.max(failed_ts);

    // Within the 60s retention window, terminal records remain queryable and unreferenced locks are pruned.
    assert_eq!(edge.evict_terminal_records_at(base_ts + 30_000), 0);
    assert_eq!(edge.sandbox_record_count(), 4);
    assert_eq!(
        edge.get_sandbox(sbx_stopped.sandbox_id.as_str())
            .unwrap()
            .state,
        SandboxState::Stopped
    );
    assert_eq!(
        edge.get_sandbox(sbx_failed.sandbox_id.as_str())
            .unwrap()
            .state,
        SandboxState::Failed
    );
    assert_eq!(running_rec.command_log.inflight_lock_count(), 0);
    assert_eq!(stopped_rec.command_log.inflight_lock_count(), 0);
    assert_eq!(failed_rec.command_log.inflight_lock_count(), 0);

    // Past retention window, Stopped and Failed records are evicted and their CommandLogs cleared.
    assert_eq!(edge.evict_terminal_records_at(base_ts + 61_000), 2);
    assert_eq!(edge.sandbox_record_count(), 2);
    assert_eq!(
        edge.get_sandbox(sbx_stopped.sandbox_id.as_str())
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    assert_eq!(
        edge.get_sandbox(sbx_failed.sandbox_id.as_str())
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    assert!(stopped_rec.command_log.is_empty());
    assert!(failed_rec.command_log.is_empty());
    assert_eq!(stopped_rec.command_log.inflight_lock_count(), 0);
    assert_eq!(failed_rec.command_log.inflight_lock_count(), 0);

    // Active sandboxes (Running and Paused) are never evicted.
    assert_eq!(
        edge.get_sandbox(sbx_running.sandbox_id.as_str())
            .unwrap()
            .state,
        SandboxState::Running
    );
    assert_eq!(
        edge.get_sandbox(sbx_paused.sandbox_id.as_str())
            .unwrap()
            .state,
        SandboxState::Paused
    );
    assert_eq!(running_rec.command_log.len(), 1);
}

#[tokio::test]
async fn max_terminal_records_evicts_oldest_and_preserves_held_locks() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-evict-cap");
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;
    cfg.terminal_record_retention_secs = 900;
    cfg.max_terminal_records = 2;

    let edge = EdgeDaemon::with_host_probe(
        cfg,
        Arc::new(MockStorageProvider::default()),
        Arc::new(MockSandboxRuntime::default()),
        Arc::new(crate::MockHostResourceProbe::healthy()),
    );

    let active_running = edge
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let active_paused = edge
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    edge.pause_sandbox(active_paused.sandbox_id.as_str())
        .await
        .unwrap();

    let active_rec = edge
        .get_record_for_test(&active_running.sandbox_id)
        .unwrap();
    let held_lock = active_rec.command_log.key_lock("in-flight-key");
    let stale_lock = active_rec.command_log.key_lock("stale-key");
    drop(stale_lock);
    assert_eq!(active_rec.command_log.inflight_lock_count(), 2);

    let mut stopped_ids = Vec::new();
    for i in 0..4u64 {
        let sbx = edge
            .create_sandbox(CreateSandboxRequest::default())
            .await
            .unwrap();
        edge.stop_sandbox(sbx.sandbox_id.as_str()).await.unwrap();
        edge.set_record_terminal_since_ms_for_test(&sbx.sandbox_id, Some(10_000 + i * 1_000));
        stopped_ids.push(sbx.sandbox_id);
    }

    // All 4 stopped records are within 900s retention, so cap=2 evicts the 2 oldest.
    let evicted = edge.evict_terminal_records_at(20_000);
    assert_eq!(evicted, 2);
    assert_eq!(
        edge.get_sandbox(stopped_ids[0].as_str()).unwrap_err().code,
        ErrorCode::NotFound
    );
    assert_eq!(
        edge.get_sandbox(stopped_ids[1].as_str()).unwrap_err().code,
        ErrorCode::NotFound
    );
    assert_eq!(
        edge.get_sandbox(stopped_ids[2].as_str()).unwrap().state,
        SandboxState::Stopped
    );
    assert_eq!(
        edge.get_sandbox(stopped_ids[3].as_str()).unwrap().state,
        SandboxState::Stopped
    );
    assert_eq!(
        edge.get_sandbox(active_running.sandbox_id.as_str())
            .unwrap()
            .state,
        SandboxState::Running
    );
    assert_eq!(
        edge.get_sandbox(active_paused.sandbox_id.as_str())
            .unwrap()
            .state,
        SandboxState::Paused
    );

    assert_eq!(active_rec.command_log.inflight_lock_count(), 1);
    drop(held_lock);
    let _ = edge.reap_expired_once().await;
    assert_eq!(active_rec.command_log.inflight_lock_count(), 0);
}
