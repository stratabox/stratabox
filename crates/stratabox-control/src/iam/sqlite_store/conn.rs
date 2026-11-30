//! Safe RAII wrappers (`SqliteConn`, `SqliteStmt`, `TxGuard`) and WAL schema bootstrap over
//! dynamically loaded `libsqlite3.so.0`.

use super::ffi::{
    db_error_string, sqlite3, sqlite3_stmt, sqlite_api, SqliteApi, BUSY_TIMEOUT_MS, SQLITE_DONE,
    SQLITE_NULL, SQLITE_OK, SQLITE_OPEN_CREATE, SQLITE_OPEN_FULLMUTEX, SQLITE_OPEN_READWRITE,
    SQLITE_ROW, SQLITE_TRANSIENT,
};
use libc::{c_char, c_int};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{self, NonNull};
use stratabox_proto::error::{ApiError, ApiResult};

const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS iam_meta (
    key   TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS iam_projects (
    project_id       TEXT PRIMARY KEY NOT NULL,
    parent_id        TEXT REFERENCES iam_projects(project_id) ON DELETE RESTRICT,
    display_name     TEXT NOT NULL,
    permissions_json TEXT NOT NULL,
    quotas_json      TEXT NOT NULL,
    created_at_ms    INTEGER NOT NULL,
    updated_at_ms    INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_iam_projects_parent_id
    ON iam_projects(parent_id);

CREATE TABLE IF NOT EXISTS iam_tokens (
    token_hash    TEXT PRIMARY KEY NOT NULL,
    token_id      TEXT NOT NULL UNIQUE,
    token_prefix  TEXT NOT NULL,
    project_id    TEXT NOT NULL REFERENCES iam_projects(project_id) ON DELETE CASCADE,
    principal     TEXT NOT NULL,
    scopes_json   TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER,
    revoked_at_ms INTEGER
);

CREATE INDEX IF NOT EXISTS idx_iam_tokens_project_id
    ON iam_tokens(project_id);
";

/// RAII wrapper around a `sqlite3*` connection handle calling `sqlite3_close_v2` on `Drop`.
pub(super) struct SqliteConn {
    api: &'static SqliteApi,
    db: NonNull<sqlite3>,
}

// SAFETY: `SqliteConn` is opened with `SQLITE_OPEN_FULLMUTEX` and exclusively accessed behind a
// `parking_lot::Mutex<SqliteConn>`, so moving it across threads is sound.
unsafe impl Send for SqliteConn {}

impl Drop for SqliteConn {
    fn drop(&mut self) {
        // SAFETY: `self.db` is an owned, open `sqlite3*` handle and all `SqliteStmt`s borrow
        // `&SqliteConn` so they are guaranteed to be finalized prior to `Drop`.
        unsafe {
            let _ = (self.api.close_v2)(self.db.as_ptr());
        }
    }
}

impl SqliteConn {
    pub(super) fn open(path: Option<&Path>) -> ApiResult<(Self, Option<PathBuf>)> {
        let api = sqlite_api()?;

        let (c_filename, resolved_file_path) = match path {
            Some(p) if p != Path::new(":memory:") => {
                if let Some(parent) = p.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent).map_err(|e| {
                            ApiError::internal(format!(
                                "failed creating parent directory '{}' for IAM SQLite store: {e}",
                                parent.display()
                            ))
                        })?;
                    }
                }
                let c_path = CString::new(p.as_os_str().as_bytes()).map_err(|_| {
                    ApiError::invalid_argument("IAM SQLite database path contains interior NUL")
                })?;
                (c_path, Some(p.to_path_buf()))
            }
            _ => (
                CString::new(":memory:").expect("static literal without NUL"),
                None,
            ),
        };

        let mut raw_db: *mut sqlite3 = ptr::null_mut();
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
        // SAFETY: `c_filename` is NUL-terminated, `raw_db` receives the allocated `sqlite3*`.
        let rc = unsafe { (api.open_v2)(c_filename.as_ptr(), &mut raw_db, flags, ptr::null()) };
        if rc != SQLITE_OK || raw_db.is_null() {
            let detail = if raw_db.is_null() {
                format!("sqlite3_open_v2 failed with rc={rc} (null handle)")
            } else {
                let msg = unsafe { db_error_string(api, raw_db) };
                unsafe {
                    let _ = (api.close_v2)(raw_db);
                }
                format!("sqlite3_open_v2 failed (rc={rc}): {msg}")
            };
            return Err(ApiError::internal(detail));
        }

        let mut conn = Self {
            api,
            db: NonNull::new(raw_db).expect("checked non-null"),
        };

        let bt_rc = unsafe { (api.busy_timeout)(conn.db.as_ptr(), BUSY_TIMEOUT_MS) };
        if bt_rc != SQLITE_OK {
            return Err(conn.last_error("sqlite3_busy_timeout", bt_rc));
        }

        let mode = conn.query_single_text("PRAGMA journal_mode = WAL;")?;
        if resolved_file_path.is_some() && !mode.eq_ignore_ascii_case("wal") {
            return Err(ApiError::internal(format!(
                "expected SQLite WAL journal_mode ('wal'), got '{mode}'"
            )));
        }

        conn.exec_batch(
            "PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;",
        )?;
        conn.exec_batch(SCHEMA_SQL)?;

        Ok((conn, resolved_file_path))
    }

    pub(super) fn last_error(&self, context: &str, rc: c_int) -> ApiError {
        let msg = unsafe { db_error_string(self.api, self.db.as_ptr()) };
        ApiError::internal(format!("IAM SQLite {context} failed (rc={rc}): {msg}"))
    }

    pub(super) fn exec_batch(&mut self, sql: &str) -> ApiResult<()> {
        let c_sql = CString::new(sql)
            .map_err(|_| ApiError::internal("SQLite batch SQL contains interior NUL"))?;
        let rc = unsafe {
            (self.api.exec)(
                self.db.as_ptr(),
                c_sql.as_ptr(),
                None,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK {
            return Err(self.last_error("sqlite3_exec", rc));
        }
        Ok(())
    }

    pub(super) fn prepare<'conn>(&'conn self, sql: &str) -> ApiResult<SqliteStmt<'conn>> {
        let c_sql = CString::new(sql)
            .map_err(|_| ApiError::internal("SQLite statement SQL contains interior NUL"))?;
        let n_byte = i32::try_from(c_sql.as_bytes_with_nul().len())
            .map_err(|_| ApiError::internal("SQLite SQL exceeds i32 length"))?;
        let mut raw_stmt: *mut sqlite3_stmt = ptr::null_mut();
        let rc = unsafe {
            (self.api.prepare_v2)(
                self.db.as_ptr(),
                c_sql.as_ptr(),
                n_byte,
                &mut raw_stmt,
                ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK || raw_stmt.is_null() {
            if !raw_stmt.is_null() {
                unsafe {
                    let _ = (self.api.finalize)(raw_stmt);
                }
            }
            return Err(self.last_error("sqlite3_prepare_v2", rc));
        }
        Ok(SqliteStmt {
            conn: self,
            stmt: NonNull::new(raw_stmt).expect("checked non-null"),
        })
    }

    pub(super) fn query_single_text(&self, sql: &str) -> ApiResult<String> {
        let mut stmt = self.prepare(sql)?;
        if stmt.step_row()? {
            Ok(stmt.column_text_opt(0)?.unwrap_or_default())
        } else {
            Err(ApiError::internal(format!(
                "expected row from SQLite query '{sql}'"
            )))
        }
    }
}

/// RAII prepared statement borrowing `&'conn SqliteConn` and calling `sqlite3_finalize` on `Drop`.
pub(super) struct SqliteStmt<'conn> {
    conn: &'conn SqliteConn,
    stmt: NonNull<sqlite3_stmt>,
}

impl Drop for SqliteStmt<'_> {
    fn drop(&mut self) {
        unsafe {
            let _ = (self.conn.api.finalize)(self.stmt.as_ptr());
        }
    }
}

impl SqliteStmt<'_> {
    pub(super) fn bind_text(&mut self, idx: c_int, val: &str) -> ApiResult<()> {
        let len = i32::try_from(val.len())
            .map_err(|_| ApiError::invalid_argument("bound text exceeds 2 GiB SQLite limit"))?;
        let rc = unsafe {
            (self.conn.api.bind_text)(
                self.stmt.as_ptr(),
                idx,
                val.as_ptr().cast::<c_char>(),
                len,
                SQLITE_TRANSIENT,
            )
        };
        if rc != SQLITE_OK {
            return Err(self.conn.last_error("sqlite3_bind_text", rc));
        }
        Ok(())
    }

    pub(super) fn bind_opt_text(&mut self, idx: c_int, val: Option<&str>) -> ApiResult<()> {
        match val {
            Some(s) => self.bind_text(idx, s),
            None => self.bind_null(idx),
        }
    }

    pub(super) fn bind_u64_bits(&mut self, idx: c_int, val: u64) -> ApiResult<()> {
        let rc = unsafe { (self.conn.api.bind_int64)(self.stmt.as_ptr(), idx, val as i64) };
        if rc != SQLITE_OK {
            return Err(self.conn.last_error("sqlite3_bind_int64", rc));
        }
        Ok(())
    }

    pub(super) fn bind_opt_u64_bits(&mut self, idx: c_int, val: Option<u64>) -> ApiResult<()> {
        match val {
            Some(v) => self.bind_u64_bits(idx, v),
            None => self.bind_null(idx),
        }
    }

    pub(super) fn bind_null(&mut self, idx: c_int) -> ApiResult<()> {
        let rc = unsafe { (self.conn.api.bind_null)(self.stmt.as_ptr(), idx) };
        if rc != SQLITE_OK {
            return Err(self.conn.last_error("sqlite3_bind_null", rc));
        }
        Ok(())
    }

    pub(super) fn step_row(&mut self) -> ApiResult<bool> {
        let rc = unsafe { (self.conn.api.step)(self.stmt.as_ptr()) };
        match rc {
            SQLITE_ROW => Ok(true),
            SQLITE_DONE => Ok(false),
            other => Err(self.conn.last_error("sqlite3_step", other)),
        }
    }

    pub(super) fn step_done(&mut self) -> ApiResult<()> {
        if self.step_row()? {
            return Err(ApiError::internal(
                "unexpected SQLITE_ROW from write statement",
            ));
        }
        Ok(())
    }

    pub(super) fn column_is_null(&self, col: c_int) -> bool {
        unsafe { (self.conn.api.column_type)(self.stmt.as_ptr(), col) == SQLITE_NULL }
    }

    pub(super) fn column_text_opt(&self, col: c_int) -> ApiResult<Option<String>> {
        if self.column_is_null(col) {
            return Ok(None);
        }
        let ptr = unsafe { (self.conn.api.column_text)(self.stmt.as_ptr(), col) };
        if ptr.is_null() {
            return Ok(None);
        }
        let n_bytes = unsafe { (self.conn.api.column_bytes)(self.stmt.as_ptr(), col) };
        if n_bytes <= 0 {
            return Ok(Some(String::new()));
        }
        let bytes = unsafe { std::slice::from_raw_parts(ptr, n_bytes as usize) };
        let s = std::str::from_utf8(bytes).map_err(|e| {
            ApiError::internal(format!("invalid UTF-8 in SQLite column {col}: {e}"))
        })?;
        Ok(Some(s.to_owned()))
    }

    pub(super) fn column_text_req(&self, col: c_int) -> ApiResult<String> {
        self.column_text_opt(col)?.ok_or_else(|| {
            ApiError::internal(format!("unexpected NULL in NOT NULL SQLite column {col}"))
        })
    }

    pub(super) fn column_u64_bits(&self, col: c_int) -> u64 {
        let raw = unsafe { (self.conn.api.column_int64)(self.stmt.as_ptr(), col) };
        raw as u64
    }

    pub(super) fn column_opt_u64_bits(&self, col: c_int) -> Option<u64> {
        if self.column_is_null(col) {
            None
        } else {
            Some(self.column_u64_bits(col))
        }
    }
}

/// RAII transaction rollback guard (`ROLLBACK` on early error return or panic unwind).
pub(super) struct TxGuard<'a> {
    pub(super) conn: &'a mut SqliteConn,
    committed: bool,
}

impl<'a> TxGuard<'a> {
    pub(super) fn begin(conn: &'a mut SqliteConn) -> ApiResult<Self> {
        conn.exec_batch("BEGIN IMMEDIATE;")?;
        Ok(Self {
            conn,
            committed: false,
        })
    }

    pub(super) fn commit(mut self) -> ApiResult<()> {
        self.conn.exec_batch("COMMIT;")?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for TxGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.conn.exec_batch("ROLLBACK;");
        }
    }
}
