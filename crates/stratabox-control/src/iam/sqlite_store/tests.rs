use super::ffi::CANDIDATES;
use super::*;
use crate::iam::hash_token;
use std::collections::{BTreeMap, BTreeSet};
use stratabox_proto::iam::{AuthContext, Permission, Project, ProjectQuotas, ProjectUsage};
use stratabox_proto::models::BackendKind;
use uuid::Uuid;

#[test]
fn sqlite_wal_mode_parameterized_sql_injection_safety_and_rollback() {
    let tmp_dir = std::env::temp_dir().join(format!("stratabox-iam-sql-{}", Uuid::new_v4()));
    let db_file = tmp_dir.join("nested/dir/iam.sqlite3");

    let store = SqliteIamStore::open(Some(&db_file)).expect("open file-backed SQLite WAL DB");
    assert_eq!(store.journal_mode().unwrap().to_ascii_lowercase(), "wal");
    assert_eq!(store.db_path(), Some(db_file.as_path()));

    let root_proj = Project {
        project_id: "root".into(),
        name: "Root'; DROP TABLE iam_projects; --".into(),
        parent_project_id: None,
        children_ids: Vec::new(),
        permissions: Permission::all(),
        quotas: ProjectQuotas {
            max_cpu_cores: 64,
            max_memory_mb: u64::MAX,
            max_sandboxes_total: 16,
            max_sandboxes_per_backend: BTreeMap::from([(BackendKind::MicroVm, 8)]),
        },
        self_usage: ProjectUsage::default(),
        created_at_ms: 1_700_000_000_000,
    };
    let raw_secret = "stratabox-secret-never-persisted-in-cleartext";
    let root_tok = PersistedTokenRecord {
        token_hash: hash_token(raw_secret),
        token_prefix: "bootstrap".into(),
        auth: AuthContext {
            token_id: "tid-root-bootstrap".into(),
            principal: "admin'; DELETE FROM iam_tokens; --".into(),
            project_id: "root".into(),
            permissions: Permission::all(),
            expires_at_ms: Some(u64::MAX),
        },
        created_at_ms: 1_700_000_000_000,
    };
    store.bootstrap_root(&root_proj, &root_tok).unwrap();

    let orphan = Project {
        project_id: "orphan".into(),
        name: "Orphan".into(),
        parent_project_id: Some("nonexistent-parent".into()),
        children_ids: Vec::new(),
        permissions: BTreeSet::from([Permission::Create]),
        quotas: ProjectQuotas::zero(),
        self_usage: ProjectUsage::default(),
        created_at_ms: 1_700_000_000_001,
    };
    assert!(store
        .insert_project_and_optional_token(&orphan, None)
        .is_err());

    let valid_child = Project {
        project_id: "team-a".into(),
        name: "Team A".into(),
        parent_project_id: Some("root".into()),
        children_ids: Vec::new(),
        permissions: BTreeSet::from([Permission::Create]),
        quotas: ProjectQuotas::zero(),
        self_usage: ProjectUsage::default(),
        created_at_ms: 1_700_000_000_002,
    };
    store
        .insert_project_and_optional_token(&valid_child, None)
        .expect("valid child insert after FK rollback");

    let mut disk_bytes = std::fs::read(&db_file).unwrap();
    let wal_file = PathBuf::from(format!("{}-wal", db_file.display()));
    if let Ok(wal_bytes) = std::fs::read(&wal_file) {
        disk_bytes.extend_from_slice(&wal_bytes);
    }
    assert!(
        !disk_bytes
            .windows(raw_secret.len())
            .any(|w| w == raw_secret.as_bytes()),
        "plaintext bearer token must NEVER appear anywhere in SQLite DB or WAL files"
    );

    let raw_rows = store.raw_token_hashes_and_columns().unwrap();
    assert_eq!(raw_rows.len(), 1);
    assert_eq!(raw_rows[0].0, hash_token(raw_secret).to_hex());
    assert_eq!(raw_rows[0].1, "tid-root-bootstrap");
    assert_eq!(raw_rows[0].2, None);

    drop(store);

    let reopened = SqliteIamStore::open(Some(&db_file)).expect("reopen SQLite WAL DB");
    assert_eq!(reopened.journal_mode().unwrap().to_ascii_lowercase(), "wal");
    let snap = reopened.load_all().unwrap();
    assert_eq!(snap.root_project_id.as_deref(), Some("root"));
    assert_eq!(snap.projects.len(), 2);
    let loaded_root = snap.projects.get("root").unwrap();
    assert_eq!(loaded_root.name, "Root'; DROP TABLE iam_projects; --");
    assert_eq!(loaded_root.quotas.max_memory_mb, u64::MAX);
    assert_eq!(loaded_root.children_ids, vec!["team-a".to_string()]);
    assert_eq!(snap.active_tokens.len(), 1);
    assert_eq!(snap.active_tokens[0].token_hash, hash_token(raw_secret));
    assert_eq!(snap.active_tokens[0].auth.expires_at_ms, Some(u64::MAX));

    drop(reopened);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn sqlite_dlopen_candidates_include_x86_64_and_aarch64_multiarch_paths() {
    let strs: Vec<&str> = CANDIDATES.iter().map(|c| c.to_str().unwrap()).collect();
    assert!(strs.contains(&"/usr/lib/aarch64-linux-gnu/libsqlite3.so.0"));
    assert!(strs.contains(&"/lib/aarch64-linux-gnu/libsqlite3.so.0"));
    assert!(strs.contains(&"/usr/lib/x86_64-linux-gnu/libsqlite3.so.0"));
    assert!(strs.contains(&"/lib/x86_64-linux-gnu/libsqlite3.so.0"));
}
