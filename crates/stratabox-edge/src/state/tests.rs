//! Unit tests for `SandboxRecord` lifecycle gates and atomic `state.json` persistence.

use super::*;
use stratabox_proto::{BackendKind, CreateSandboxRequest, SandboxId, SandboxState};

#[test]
fn atomic_persistence_and_lifecycle_guards_roundtrip_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let sandbox_dir = tmp.path().join("sandboxes/sbx-1");
    let sid = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let req = CreateSandboxRequest {
        knowledge_cutoff: Some("2025-03-01".into()),
        blocked_repos: vec!["django/django".into()],
        ..CreateSandboxRequest::default()
    };

    let rec = SandboxRecord::new_creating(sid.clone(), "edge01".into(), &req, sandbox_dir.clone());
    rec.set_state(SandboxState::Running);
    rec.set_pid(Some(4242));
    rec.set_allocated_gpus(vec!["GPU-0".into()]);

    {
        let FastAcquireOutcome::Acquired(_op) = rec.try_acquire_running_fast() else {
            panic!("expected Acquired");
        };
        assert_eq!(rec.in_flight_ops(), 1);
    }
    assert_eq!(rec.in_flight_ops(), 0);

    rec.persist_state_blocking().unwrap();
    assert!(!sandbox_dir.join(SANDBOX_STATE_TMP_FILE_NAME).exists());
    let raw = std::fs::read(sandbox_dir.join(SANDBOX_STATE_FILE_NAME)).unwrap();
    let persisted: PersistedSandboxState = serde_json::from_slice(&raw).unwrap();
    assert_eq!(persisted.sandbox_id, sid);
    assert_eq!(persisted.pid, Some(4242));

    let restored = SandboxRecord::from_persisted(&persisted, "edge01".into(), sandbox_dir.clone());
    let info = restored.to_sandbox_info();
    assert_eq!(info.state, SandboxState::Running);
    assert_eq!(info.allocated_gpus, vec!["GPU-0".to_string()]);
    assert_eq!(info.knowledge_cutoff.as_deref(), Some("2025-03-01"));

    restored.remove_persisted_state_blocking();
    assert!(!sandbox_dir.join(SANDBOX_STATE_FILE_NAME).exists());
}
