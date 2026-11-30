//! Zero-config embedded SQLite3 WAL persistence engine for [`super::IamService`].
//!
//! Dynamically loads `libsqlite3.so.0` (with multiarch and `libsqlite3.so` fallbacks) via
//! `libc::dlopen(..., RTLD_NOW | RTLD_LOCAL)` + `libc::dlsym`, wrapping raw SQLite handles in
//! strict RAII types (`SqliteConn`, `SqliteStmt`, `TxGuard`) guarded by a `parking_lot::Mutex`.
//!
//! Security & durability invariants:
//! - Every SQL parameter is bound via `sqlite3_bind_text` / `sqlite3_bind_int64` / `sqlite3_bind_null`
//!   with `SQLITE_TRANSIENT` (zero dynamic SQL string interpolation).
//! - Bearer tokens are persisted strictly by 64-char SHA-256 hex digest (`token_hash`); plaintext
//!   bearer secrets never enter this module.
//! - File-backed databases enforce `PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;
//!   PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;` and verify `"wal"` activation on open.

mod conn;
mod ffi;
mod iam_repo;
#[cfg(test)]
mod tests;

use super::TokenDigest;
use conn::SqliteConn;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use stratabox_proto::error::ApiResult;
use stratabox_proto::iam::{AuthContext, Project};

#[derive(Debug, Clone)]
pub(super) struct PersistedTokenRecord {
    pub token_hash: TokenDigest,
    pub token_prefix: String,
    pub auth: AuthContext,
    pub created_at_ms: u64,
}

#[derive(Debug, Default)]
pub(super) struct LoadedIamSnapshot {
    pub root_project_id: Option<String>,
    pub projects: HashMap<String, Project>,
    pub active_tokens: Vec<PersistedTokenRecord>,
}

/// Thread-safe SQLite3 WAL store backing [`super::IamService`].
pub(super) struct SqliteIamStore {
    pub(self) conn: Mutex<SqliteConn>,
    db_path: Option<PathBuf>,
}

impl std::fmt::Debug for SqliteIamStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteIamStore")
            .field("db_path", &self.db_path)
            .finish()
    }
}

impl SqliteIamStore {
    pub(super) fn open(path: Option<&Path>) -> ApiResult<Self> {
        let (conn, db_path) = SqliteConn::open(path)?;
        Ok(Self {
            conn: Mutex::new(conn),
            db_path,
        })
    }

    pub(super) fn db_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }

    pub(super) fn journal_mode(&self) -> ApiResult<String> {
        let conn = self.conn.lock();
        conn.query_single_text("PRAGMA journal_mode;")
    }
}
