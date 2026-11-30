//! Auto-pause, manual-pause bidirectional drain, and failed-RPC deadlock freedom unit tests.

use super::{test_config, PauseRaceRuntime};
use crate::EdgeDaemon;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::{
    BackendKind, CreateSandboxRequest, ExecRequest, MockStorageProvider, SandboxState,
};

#[tokio::test]
async fn pause_race_1_auto_pause_blocks_concurrent_exec_until_pause_completes_then_auto_resumes() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-prace-1");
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
            idle_auto_pause_ms: Some(10),
            ttl_running_stop: 60,
            ttl_max_lifetime: 300,
            ..Default::default()
        })
        .await
        .unwrap();
    let id = sbx.sandbox_id.as_str().to_string();

    tokio::time::sleep(Duration::from_millis(20)).await;
    runtime.block_pause.store(true, Ordering::Release);

    let edge_reap = edge.clone();
    let reap_task = tokio::spawn(async move { edge_reap.reap_expired_once().await });

    tokio::time::timeout(Duration::from_secs(5), runtime.pause_entered.notified())
        .await
        .expect("auto_pause_if_idle should enter runtime.pause()");

    // External wire state remains `RUNNING` while `pausing` is raised internally.
    let mid_info = edge.get_sandbox(&id).unwrap();
    assert_eq!(mid_info.state, SandboxState::Running);
    assert!(serde_json::to_string(&mid_info)
        .unwrap()
        .contains("\"state\":\"RUNNING\""));
    assert!(edge
        .get_record_for_test(&sbx.sandbox_id)
        .unwrap()
        .is_pausing());

    let connects_before = runtime.connect_calls.load(Ordering::Acquire);
    let edge_exec = edge.clone();
    let id_exec = id.clone();
    let exec_task = tokio::spawn(async move {
        edge_exec
            .exec(
                &id_exec,
                ExecRequest {
                    cmd: "echo after-auto-pause".into(),
                    ..Default::default()
                },
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(!exec_task.is_finished(), "exec must queue while pausing");
    assert_eq!(
        runtime.connect_calls.load(Ordering::Acquire),
        connects_before,
        "exec must not invoke connect_aether while runtime.pause() is in flight"
    );
    assert_eq!(
        runtime.connect_during_pause_count.load(Ordering::Acquire),
        0
    );

    runtime.release_pause.notify_one();
    tokio::time::timeout(Duration::from_secs(5), reap_task)
        .await
        .unwrap()
        .unwrap();
    let exec_resp = tokio::time::timeout(Duration::from_secs(5), exec_task)
        .await
        .unwrap()
        .unwrap()
        .expect("exec must succeed without SandboxFailed");

    assert_eq!(exec_resp.stdout, "after-auto-pause\n");
    assert!(
        exec_resp.auto_resumed,
        "queued exec must observe auto_resumed == true after auto-pause completes"
    );
    assert_eq!(
        runtime.connect_during_pause_count.load(Ordering::Acquire),
        0
    );
    assert_eq!(runtime.pause_calls.load(Ordering::Acquire), 1);
    assert_eq!(runtime.resume_calls.load(Ordering::Acquire), 1);
    assert_eq!(edge.get_sandbox(&id).unwrap().state, SandboxState::Running);

    edge.stop_sandbox(&id).await.unwrap();
}

#[tokio::test]
async fn pause_race_2_ten_concurrent_execs_during_auto_pause_resume_once_with_zero_rpc_leaks() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-prace-2");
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
            idle_auto_pause_ms: Some(10),
            ttl_running_stop: 60,
            ttl_max_lifetime: 300,
            ..Default::default()
        })
        .await
        .unwrap();
    let id = sbx.sandbox_id.as_str().to_string();

    tokio::time::sleep(Duration::from_millis(20)).await;
    runtime.block_pause.store(true, Ordering::Release);

    let edge_reap = edge.clone();
    let reap_task = tokio::spawn(async move { edge_reap.reap_expired_once().await });

    tokio::time::timeout(Duration::from_secs(5), runtime.pause_entered.notified())
        .await
        .unwrap();

    let mut exec_tasks = Vec::new();
    for i in 0..10usize {
        let edge_c = edge.clone();
        let id_c = id.clone();
        exec_tasks.push(tokio::spawn(async move {
            edge_c
                .exec(
                    &id_c,
                    ExecRequest {
                        cmd: format!("echo stampede-{i}"),
                        ..Default::default()
                    },
                )
                .await
        }));
    }

    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        runtime.connect_during_pause_count.load(Ordering::Acquire),
        0,
        "concurrent execs must not leak into runtime.pause()"
    );

    runtime.release_pause.notify_one();
    tokio::time::timeout(Duration::from_secs(5), reap_task)
        .await
        .unwrap()
        .unwrap();

    let mut auto_resumed_count = 0usize;
    for (i, task) in exec_tasks.into_iter().enumerate() {
        let resp = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap_or_else(|e| panic!("concurrent exec #{i} failed: {e}"));
        assert_eq!(resp.stdout, format!("stampede-{i}\n"));
        if resp.auto_resumed {
            auto_resumed_count += 1;
        }
    }

    assert_eq!(
        runtime.resume_calls.load(Ordering::Acquire),
        1,
        "concurrent execs must trigger runtime.resume() at most once"
    );
    assert_eq!(auto_resumed_count, 1);
    assert_eq!(
        runtime.connect_during_pause_count.load(Ordering::Acquire),
        0
    );
    assert_eq!(edge.get_sandbox(&id).unwrap().state, SandboxState::Running);

    edge.stop_sandbox(&id).await.unwrap();
}

#[tokio::test]
async fn pause_race_3_manual_pause_bidirectional_drain_and_failed_rpc_no_deadlock() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-prace-3");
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

    // Case A: in-flight `exec_1` drains before `pause_sandbox()` invokes `runtime.pause()`, while
    // `exec_2` arriving during drain queues behind `lifecycle_lock` without bumping `in_flight_ops`.
    rec.clear_idle_streams();
    runtime.block_next_connect.store(true, Ordering::Release);
    runtime.block_pause.store(true, Ordering::Release);

    let edge_e1 = edge.clone();
    let id_e1 = id.clone();
    let exec1_task = tokio::spawn(async move {
        edge_e1
            .exec(
                &id_e1,
                ExecRequest {
                    cmd: "echo inflight-before-pause".into(),
                    ..Default::default()
                },
            )
            .await
    });

    tokio::time::timeout(Duration::from_secs(5), runtime.connect_entered.notified())
        .await
        .unwrap();
    assert_eq!(rec.in_flight_ops(), 1);

    let edge_p = edge.clone();
    let id_p = id.clone();
    let pause_task = tokio::spawn(async move { edge_p.pause_sandbox(&id_p).await });

    for _ in 0..100 {
        if rec.is_pausing() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(rec.is_pausing(), "manual pause must raise pausing barrier");
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        runtime.pause_calls.load(Ordering::Acquire),
        0,
        "manual pause must wait for in-flight exec_1 to drain before calling runtime.pause()"
    );

    let connects_before_e2 = runtime.connect_calls.load(Ordering::Acquire);
    let edge_e2 = edge.clone();
    let id_e2 = id.clone();
    let exec2_task = tokio::spawn(async move {
        edge_e2
            .exec(
                &id_e2,
                ExecRequest {
                    cmd: "echo queued-during-pause".into(),
                    ..Default::default()
                },
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        rec.in_flight_ops(),
        1,
        "queued exec_2 must not increment in_flight_ops while pausing is raised"
    );
    assert_eq!(
        runtime.connect_calls.load(Ordering::Acquire),
        connects_before_e2
    );

    runtime.release_connect.notify_one();
    let e1_resp = tokio::time::timeout(Duration::from_secs(5), exec1_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(e1_resp.stdout, "inflight-before-pause\n");
    assert!(!e1_resp.auto_resumed);

    tokio::time::timeout(Duration::from_secs(5), runtime.pause_entered.notified())
        .await
        .expect("pause_sandbox should enter runtime.pause() after exec_1 drained");
    assert_eq!(runtime.pause_calls.load(Ordering::Acquire), 1);
    assert!(!exec2_task.is_finished(), "exec_2 still waits for pause");

    runtime.release_pause.notify_one();
    let pause_resp = tokio::time::timeout(Duration::from_secs(5), pause_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(pause_resp.state, SandboxState::Paused);

    let e2_resp = tokio::time::timeout(Duration::from_secs(5), exec2_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(e2_resp.stdout, "queued-during-pause\n");
    assert!(e2_resp.auto_resumed);
    assert_eq!(
        runtime.connect_during_pause_count.load(Ordering::Acquire),
        0
    );

    // Case B: an in-flight `exec` encountering an RPC transport failure while `pause_sandbox`
    // holds `lifecycle_lock` and awaits `wait_ops_drained()` must yield immediately without deadlocking.
    rec.clear_idle_streams();
    runtime.block_next_connect.store(true, Ordering::Release);
    runtime
        .fail_next_connect_after_release
        .store(true, Ordering::Release);
    runtime.block_pause.store(false, Ordering::Release);

    let edge_fail_exec = edge.clone();
    let id_fail_exec = id.clone();
    let fail_exec_task = tokio::spawn(async move {
        edge_fail_exec
            .exec(
                &id_fail_exec,
                ExecRequest {
                    cmd: "echo doomed".into(),
                    ..Default::default()
                },
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), runtime.connect_entered.notified())
        .await
        .unwrap();

    let edge_p2 = edge.clone();
    let id_p2 = id.clone();
    let pause2_task = tokio::spawn(async move { edge_p2.pause_sandbox(&id_p2).await });
    for _ in 0..100 {
        if rec.is_pausing() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(rec.is_pausing());

    runtime.release_connect.notify_one();
    let fail_res = tokio::time::timeout(Duration::from_secs(5), fail_exec_task)
        .await
        .expect("failing in-flight exec must not deadlock against pause_sandbox")
        .unwrap();
    assert!(fail_res.is_err());

    let p2_res = tokio::time::timeout(Duration::from_secs(5), pause2_task)
        .await
        .expect("pause_sandbox must finish once failing exec drops ActiveOpGuard")
        .unwrap()
        .unwrap();
    assert_eq!(p2_res.state, SandboxState::Paused);

    edge.stop_sandbox(&id).await.unwrap();
}
