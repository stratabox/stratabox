//! Dynamic `dlopen`/`dlsym` loader for `libsqlite3.so.0` (`x86_64` and `aarch64` multiarch paths)
//! and low-level C ABI function pointer table.

use libc::{c_char, c_int, c_uchar, c_void};
use std::ffi::CStr;
use std::ptr;
use std::sync::OnceLock;
use stratabox_proto::error::{ApiError, ApiResult};

#[repr(C)]
pub(super) struct sqlite3 {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct sqlite3_stmt {
    _private: [u8; 0],
}

pub(super) const SQLITE_OK: c_int = 0;
pub(super) const SQLITE_ROW: c_int = 100;
pub(super) const SQLITE_DONE: c_int = 101;
pub(super) const SQLITE_NULL: c_int = 5;

pub(super) const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
pub(super) const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;
pub(super) const SQLITE_OPEN_FULLMUTEX: c_int = 0x0001_0000;

/// `SQLITE_TRANSIENT` (`(sqlite3_destructor_type)-1`): instructs SQLite to copy bound buffers
/// immediately inside `sqlite3_bind_*` before returning.
pub(super) const SQLITE_TRANSIENT: isize = -1;

pub(super) const BUSY_TIMEOUT_MS: c_int = 5_000;

type SqliteExecCallback =
    Option<unsafe extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int>;

pub(super) struct SqliteApi {
    pub(super) open_v2: unsafe extern "C" fn(
        filename: *const c_char,
        pp_db: *mut *mut sqlite3,
        flags: c_int,
        z_vfs: *const c_char,
    ) -> c_int,
    pub(super) close_v2: unsafe extern "C" fn(db: *mut sqlite3) -> c_int,
    pub(super) exec: unsafe extern "C" fn(
        db: *mut sqlite3,
        sql: *const c_char,
        callback: SqliteExecCallback,
        arg: *mut c_void,
        errmsg: *mut *mut c_char,
    ) -> c_int,
    pub(super) busy_timeout: unsafe extern "C" fn(db: *mut sqlite3, ms: c_int) -> c_int,
    pub(super) prepare_v2: unsafe extern "C" fn(
        db: *mut sqlite3,
        z_sql: *const c_char,
        n_byte: c_int,
        pp_stmt: *mut *mut sqlite3_stmt,
        pz_tail: *mut *const c_char,
    ) -> c_int,
    pub(super) bind_text: unsafe extern "C" fn(
        stmt: *mut sqlite3_stmt,
        idx: c_int,
        val: *const c_char,
        n_bytes: c_int,
        destructor: isize,
    ) -> c_int,
    pub(super) bind_int64: unsafe extern "C" fn(stmt: *mut sqlite3_stmt, idx: c_int, val: i64) -> c_int,
    pub(super) bind_null: unsafe extern "C" fn(stmt: *mut sqlite3_stmt, idx: c_int) -> c_int,
    pub(super) step: unsafe extern "C" fn(stmt: *mut sqlite3_stmt) -> c_int,
    pub(super) column_type: unsafe extern "C" fn(stmt: *mut sqlite3_stmt, col: c_int) -> c_int,
    pub(super) column_text:
        unsafe extern "C" fn(stmt: *mut sqlite3_stmt, col: c_int) -> *const c_uchar,
    pub(super) column_bytes: unsafe extern "C" fn(stmt: *mut sqlite3_stmt, col: c_int) -> c_int,
    pub(super) column_int64: unsafe extern "C" fn(stmt: *mut sqlite3_stmt, col: c_int) -> i64,
    pub(super) finalize: unsafe extern "C" fn(stmt: *mut sqlite3_stmt) -> c_int,
    pub(super) errmsg: unsafe extern "C" fn(db: *mut sqlite3) -> *const c_char,
}

unsafe fn dlerror_message() -> String {
    // SAFETY: `dlerror` returns either NULL or a thread-local NUL-terminated string valid until
    // the next `dl*` call on the current thread.
    let err_ptr = unsafe { libc::dlerror() };
    if err_ptr.is_null() {
        "unknown dlopen/dlsym error".to_string()
    } else {
        // SAFETY: `err_ptr` is non-null and points to a valid NUL-terminated string from `dlerror`.
        unsafe { CStr::from_ptr(err_ptr) }
            .to_string_lossy()
            .into_owned()
    }
}

unsafe fn load_symbol<F: Copy>(handle: *mut c_void, name: &'static CStr) -> Result<F, String> {
    const {
        assert!(std::mem::size_of::<F>() == std::mem::size_of::<*mut c_void>());
    }
    let _ = unsafe { libc::dlerror() };
    // SAFETY: `handle` was returned by a successful `dlopen` and `name` is NUL-terminated.
    let raw = unsafe { libc::dlsym(handle, name.as_ptr()) };
    if raw.is_null() {
        let detail = unsafe { dlerror_message() };
        return Err(format!(
            "missing SQLite symbol '{}': {detail}",
            name.to_string_lossy()
        ));
    }
    // SAFETY: `F` is a C ABI function pointer verified at compile time to match `*mut c_void`
    // pointer width per POSIX `dlsym`, and `raw` is verified non-null.
    Ok(unsafe { std::mem::transmute_copy::<*mut c_void, F>(&raw) })
}

#[cfg(target_arch = "aarch64")]
pub(super) const CANDIDATES: [&CStr; 6] = [
    c"libsqlite3.so.0",
    c"/usr/lib/aarch64-linux-gnu/libsqlite3.so.0",
    c"/lib/aarch64-linux-gnu/libsqlite3.so.0",
    c"/usr/lib/x86_64-linux-gnu/libsqlite3.so.0",
    c"/lib/x86_64-linux-gnu/libsqlite3.so.0",
    c"libsqlite3.so",
];

#[cfg(not(target_arch = "aarch64"))]
pub(super) const CANDIDATES: [&CStr; 6] = [
    c"libsqlite3.so.0",
    c"/usr/lib/x86_64-linux-gnu/libsqlite3.so.0",
    c"/lib/x86_64-linux-gnu/libsqlite3.so.0",
    c"/usr/lib/aarch64-linux-gnu/libsqlite3.so.0",
    c"/lib/aarch64-linux-gnu/libsqlite3.so.0",
    c"libsqlite3.so",
];

pub(super) fn sqlite_api() -> ApiResult<&'static SqliteApi> {
    static API: OnceLock<Result<SqliteApi, String>> = OnceLock::new();
    let res = API.get_or_init(|| {
        let mut handle: *mut c_void = ptr::null_mut();
        let mut errors = Vec::new();
        for cand in CANDIDATES {
            // SAFETY: `cand` is a static NUL-terminated C string; `RTLD_NOW | RTLD_LOCAL` resolves
            // all symbols eagerly without polluting the global symbol table.
            let h = unsafe { libc::dlopen(cand.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            if !h.is_null() {
                handle = h;
                break;
            }
            let msg = unsafe { dlerror_message() };
            errors.push(format!("{}: {msg}", cand.to_string_lossy()));
        }

        if handle.is_null() {
            return Err(format!(
                "unable to dlopen libsqlite3.so.0 ({})",
                errors.join("; ")
            ));
        }

        // SAFETY: `handle` is a valid library handle returned by `dlopen`. On symbol failure we
        // close the handle; on success the handle intentionally stays loaded for process lifetime.
        let loaded = unsafe {
            (|| -> Result<SqliteApi, String> {
                Ok(SqliteApi {
                    open_v2: load_symbol(handle, c"sqlite3_open_v2")?,
                    close_v2: load_symbol(handle, c"sqlite3_close_v2")?,
                    exec: load_symbol(handle, c"sqlite3_exec")?,
                    busy_timeout: load_symbol(handle, c"sqlite3_busy_timeout")?,
                    prepare_v2: load_symbol(handle, c"sqlite3_prepare_v2")?,
                    bind_text: load_symbol(handle, c"sqlite3_bind_text")?,
                    bind_int64: load_symbol(handle, c"sqlite3_bind_int64")?,
                    bind_null: load_symbol(handle, c"sqlite3_bind_null")?,
                    step: load_symbol(handle, c"sqlite3_step")?,
                    column_type: load_symbol(handle, c"sqlite3_column_type")?,
                    column_text: load_symbol(handle, c"sqlite3_column_text")?,
                    column_bytes: load_symbol(handle, c"sqlite3_column_bytes")?,
                    column_int64: load_symbol(handle, c"sqlite3_column_int64")?,
                    finalize: load_symbol(handle, c"sqlite3_finalize")?,
                    errmsg: load_symbol(handle, c"sqlite3_errmsg")?,
                })
            })()
        };

        if loaded.is_err() {
            unsafe {
                let _ = libc::dlclose(handle);
            }
        }
        loaded
    });

    res.as_ref().map_err(ApiError::internal)
}

pub(super) unsafe fn db_error_string(api: &SqliteApi, db: *mut sqlite3) -> String {
    // SAFETY: Caller guarantees `db` is a non-null `sqlite3*` handle.
    let ptr = unsafe { (api.errmsg)(db) };
    if ptr.is_null() {
        "unknown sqlite3 error".to_string()
    } else {
        // SAFETY: `sqlite3_errmsg` returns a valid NUL-terminated UTF-8 string managed by `db`.
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }
}
