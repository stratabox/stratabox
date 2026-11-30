//! Nested Identity and Access Management (`IamService`).
//!
//! Enforces permission and quota monotonicity across an arbitrary-depth project tree
//! (`root -> team -> harness -> sub-agent`):
//! - Permission monotonicity: child project and token permissions must be subsets of both the
//!   parent/target project permissions and the caller's permissions (`403 FORBIDDEN` on breach).
//! - Quota monotonicity: child project quotas plus parent self-usage must not exceed the parent
//!   project's CPU, memory, total sandbox, or per-backend sandbox limits.
//! - Hierarchical admission accounting: sandbox reservations atomically check self + carved child
//!   headroom + ancestor subtree usage up to `root` (`429 QUOTA_EXCEEDED` on breach).
//! - Decoupled token authentication: bearer tokens are hashed to `[u8; 32]` SHA-256 digests
//!   compared in constant time inside a concurrent `DashMap` separate from the quota `RwLock`.
//! - Embedded zero-config SQLite WAL persistence: durable project hierarchy, dynamic quota
//!   mutations, and SHA-256 hashed bearer tokens with `O(1)` in-memory hot-path `authorize`.

mod admission;
mod client;
mod projects;
mod quotas;
mod router;
mod sqlite_store;

pub use client::IamClient;

use crate::metrics::{IamMetrics, IamMetricsSnapshot};
use crate::util::CausalStamp;
use dashmap::DashMap;
use parking_lot::RwLock;
use quotas::is_ancestor_or_self_locked;
use sha2::{Digest, Sha256};
use sqlite_store::{PersistedTokenRecord, SqliteIamStore};
use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::iam::{AuthContext, Permission, Project, ProjectQuotas, ProjectUsage};
use stratabox_proto::now_epoch_ms;

pub const DEFAULT_ROOT_PROJECT_ID: &str = "root";
pub const DEFAULT_ROOT_PROJECT_NAME: &str = "StrataBox Root Project";
pub const DEFAULT_ROOT_TOKEN: &str = "stratabox-root-token";
pub const IAM_DB_PATH_ENV: &str = "STRATABOX_IAM_DB_PATH";

pub(super) const BOOTSTRAP_ROOT_TOKEN_ID: &str = "tid-root-bootstrap";

/// Fixed-size 32-byte SHA-256 bearer token digest with constant-time equality comparison.
#[derive(Debug, Clone, Copy, Eq)]
pub(super) struct TokenDigest([u8; 32]);

impl TokenDigest {
    pub(super) fn to_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }

    pub(super) fn from_hex(hex: &str) -> Option<Self> {
        if hex.len() != 64 {
            return None;
        }
        let bytes = hex.as_bytes();
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let hi = decode_hex_nibble(bytes[i * 2])?;
            let lo = decode_hex_nibble(bytes[i * 2 + 1])?;
            *slot = (hi << 4) | lo;
        }
        Some(Self(out))
    }
}

#[inline]
fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

impl PartialEq for TokenDigest {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        stratabox_proto::crypto::constant_time_eq(&self.0, &other.0)
    }
}

impl Hash for TokenDigest {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

#[inline]
pub(super) fn hash_token(raw_token: &str) -> TokenDigest {
    let mut hasher = Sha256::new();
    hasher.update(raw_token.as_bytes());
    TokenDigest(hasher.finalize().into())
}

#[derive(Debug, Clone)]
pub struct IamConfig {
    pub root_project_id: String,
    pub root_project_name: String,
    pub root_token: String,
    pub root_quotas: ProjectQuotas,
    /// Optional SQLite WAL database file path. When `None`, `STRATABOX_IAM_DB_PATH` is consulted;
    /// when unset, an ephemeral `:memory:` SQLite database is used so unit tests leave zero files.
    pub db_path: Option<PathBuf>,
}

impl Default for IamConfig {
    fn default() -> Self {
        Self {
            root_project_id: DEFAULT_ROOT_PROJECT_ID.to_string(),
            root_project_name: DEFAULT_ROOT_PROJECT_NAME.to_string(),
            root_token: DEFAULT_ROOT_TOKEN.to_string(),
            root_quotas: ProjectQuotas::unlimited(),
            db_path: None,
        }
    }
}

impl IamConfig {
    /// Construct a default `IamConfig` persisted to `path` via SQLite WAL.
    pub fn with_sqlite_path(path: impl Into<PathBuf>) -> Self {
        Self {
            db_path: Some(path.into()),
            ..Self::default()
        }
    }

    /// Fluent builder setting the SQLite WAL database file path.
    pub fn sqlite_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.db_path = Some(path.into());
        self
    }

    /// Resolve effective SQLite file path from `self.db_path` or `STRATABOX_IAM_DB_PATH`.
    pub fn resolve_db_path(&self) -> Option<PathBuf> {
        resolve_configured_db_path(
            self.db_path.as_deref(),
            std::env::var_os(IAM_DB_PATH_ENV).as_deref(),
        )
    }

    /// Resolve the SQLite WAL file path for a cluster/daemon `state_dir`, honoring
    /// `STRATABOX_IAM_DB_PATH` if set and otherwise defaulting to `{state_dir}/iam.sqlite3`.
    pub fn resolve_db_path_for_state_dir(state_dir: &Path) -> PathBuf {
        resolve_configured_db_path(None, std::env::var_os(IAM_DB_PATH_ENV).as_deref())
            .unwrap_or_else(|| state_dir.join("iam.sqlite3"))
    }
}

fn resolve_configured_db_path(
    explicit: Option<&Path>,
    env_val: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(p) = explicit {
        if !p.as_os_str().is_empty() {
            return Some(p.to_path_buf());
        }
    }
    if let Some(raw) = env_val {
        if !raw.is_empty() {
            return Some(PathBuf::from(raw));
        }
    }
    None
}

#[derive(Debug)]
pub(super) struct IamState {
    pub(super) root_project_id: String,
    pub(super) projects: HashMap<String, Project>,
    /// Number of sandboxes currently in-flight inside `POST /v1/sandboxes` per project,
    /// protecting active reservations from downward clobbering during `Watcher` reconciliation.
    pub(super) in_flight_creations: HashMap<String, u32>,
    /// Causal stamp of the most recent `commit_reservation` per project, preventing a `Watcher`
    /// poll that began before `commit_reservation` from overwriting the newly committed sandbox.
    pub(super) last_commit_stamp: HashMap<String, CausalStamp>,
}

/// Hierarchical Identity and Access Management service with `O(1)` in-memory hot-path auth and
/// write-through embedded SQLite WAL durability.
#[derive(Debug)]
pub struct IamService {
    pub(super) state: RwLock<IamState>,
    /// Concurrent token table decoupled from `state` quota write-locks.
    pub(super) tokens_by_digest: DashMap<TokenDigest, AuthContext>,
    /// Reverse lookup (`token_id -> TokenDigest`) for `O(1)` revocation and bootstrap rotation.
    token_digest_by_id: DashMap<String, TokenDigest>,
    /// Concurrent read mirror of per-project permission ceilings (`project_id -> perms`).
    project_permissions: DashMap<String, BTreeSet<Permission>>,
    /// Embedded SQLite3 WAL store (`Some` in both file-backed WAL mode and `:memory:` mode).
    store: Option<SqliteIamStore>,
    pub(super) metrics: IamMetrics,
}

impl Default for IamService {
    fn default() -> Self {
        Self::new(IamConfig::default())
    }
}

impl IamService {
    pub fn new(config: IamConfig) -> Self {
        Self::try_new(config).unwrap_or_else(|err| {
            panic!("failed to initialize IamService SQLite WAL persistence: {err}")
        })
    }

    /// Open `IamService` backed by a SQLite WAL database file at `path` (creating parent dirs).
    pub fn open(path: impl Into<PathBuf>, mut config: IamConfig) -> ApiResult<Self> {
        config.db_path = Some(path.into());
        Self::try_new(config)
    }

    /// Open `IamService` with default bootstrap config backed by a SQLite WAL file at `path`.
    pub fn open_default(path: impl Into<PathBuf>) -> ApiResult<Self> {
        Self::open(path, IamConfig::default())
    }

    /// Fallible constructor initializing SQLite WAL persistence and hydrating in-memory caches.
    pub fn try_new(config: IamConfig) -> ApiResult<Self> {
        let configured_path = config.resolve_db_path();
        let store = match configured_path.as_deref() {
            Some(path) => Some(SqliteIamStore::open(Some(path))?),
            None => match SqliteIamStore::open(None) {
                Ok(mem_store) => Some(mem_store),
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "libsqlite3 unavailable for ephemeral in-memory IamService; falling back to pure memory"
                    );
                    None
                }
            },
        };

        let now = now_epoch_ms();
        let all_perms = Permission::all();
        let root_digest = hash_token(&config.root_token);

        let tokens_by_digest = DashMap::new();
        let token_digest_by_id = DashMap::new();
        let project_permissions = DashMap::new();

        let (effective_root_id, projects) = if let Some(ref db) = store {
            let loaded = db.load_all()?;
            if loaded.projects.is_empty() {
                let root_project = Project {
                    project_id: config.root_project_id.clone(),
                    name: config.root_project_name,
                    parent_project_id: None,
                    children_ids: Vec::new(),
                    permissions: all_perms.clone(),
                    quotas: config.root_quotas,
                    self_usage: ProjectUsage::default(),
                    created_at_ms: now,
                };
                let root_auth = AuthContext {
                    token_id: BOOTSTRAP_ROOT_TOKEN_ID.to_string(),
                    principal: "root-admin".to_string(),
                    project_id: config.root_project_id.clone(),
                    permissions: all_perms.clone(),
                    expires_at_ms: None,
                };
                let root_record = PersistedTokenRecord {
                    token_hash: root_digest,
                    token_prefix: "bootstrap".to_string(),
                    auth: root_auth.clone(),
                    created_at_ms: now,
                };

                db.bootstrap_root(&root_project, &root_record)?;

                let mut map = HashMap::new();
                map.insert(config.root_project_id.clone(), root_project);
                project_permissions.insert(config.root_project_id.clone(), all_perms);
                token_digest_by_id.insert(root_auth.token_id.clone(), root_digest);
                tokens_by_digest.insert(root_digest, root_auth);

                (config.root_project_id, map)
            } else {
                let resolved_root = loaded
                    .root_project_id
                    .filter(|id| loaded.projects.contains_key(id))
                    .or_else(|| {
                        loaded
                            .projects
                            .contains_key(&config.root_project_id)
                            .then(|| config.root_project_id.clone())
                    })
                    .or_else(|| {
                        loaded
                            .projects
                            .values()
                            .find(|p| p.parent_project_id.is_none())
                            .map(|p| p.project_id.clone())
                    })
                    .unwrap_or_else(|| config.root_project_id.clone());

                for (pid, proj) in &loaded.projects {
                    project_permissions.insert(pid.clone(), proj.permissions.clone());
                }
                for rec in loaded.active_tokens {
                    token_digest_by_id.insert(rec.auth.token_id.clone(), rec.token_hash);
                    tokens_by_digest.insert(rec.token_hash, rec.auth);
                }

                // Ensure the configured bootstrap root token works (supporting secret rotation across restarts).
                if !tokens_by_digest.contains_key(&root_digest) {
                    if let Some(root_proj) = loaded.projects.get(&resolved_root) {
                        let root_auth = AuthContext {
                            token_id: BOOTSTRAP_ROOT_TOKEN_ID.to_string(),
                            principal: "root-admin".to_string(),
                            project_id: resolved_root.clone(),
                            permissions: root_proj.permissions.clone(),
                            expires_at_ms: None,
                        };
                        let root_record = PersistedTokenRecord {
                            token_hash: root_digest,
                            token_prefix: "bootstrap".to_string(),
                            auth: root_auth.clone(),
                            created_at_ms: now,
                        };
                        db.upsert_bootstrap_token(&root_record)?;
                        if let Some((_, stale_digest)) =
                            token_digest_by_id.remove(BOOTSTRAP_ROOT_TOKEN_ID)
                        {
                            tokens_by_digest.remove(&stale_digest);
                        }
                        token_digest_by_id.insert(root_auth.token_id.clone(), root_digest);
                        tokens_by_digest.insert(root_digest, root_auth);
                    }
                }

                tracing::info!(
                    db_path = ?db.db_path(),
                    projects = loaded.projects.len(),
                    tokens = tokens_by_digest.len(),
                    root_project_id = %resolved_root,
                    "hydrated IamService state from SQLite WAL store"
                );
                (resolved_root, loaded.projects)
            }
        } else {
            let root_project = Project {
                project_id: config.root_project_id.clone(),
                name: config.root_project_name,
                parent_project_id: None,
                children_ids: Vec::new(),
                permissions: all_perms.clone(),
                quotas: config.root_quotas,
                self_usage: ProjectUsage::default(),
                created_at_ms: now,
            };
            let root_auth = AuthContext {
                token_id: BOOTSTRAP_ROOT_TOKEN_ID.to_string(),
                principal: "root-admin".to_string(),
                project_id: config.root_project_id.clone(),
                permissions: all_perms.clone(),
                expires_at_ms: None,
            };
            let mut map = HashMap::new();
            map.insert(config.root_project_id.clone(), root_project);
            project_permissions.insert(config.root_project_id.clone(), all_perms);
            token_digest_by_id.insert(root_auth.token_id.clone(), root_digest);
            tokens_by_digest.insert(root_digest, root_auth);
            (config.root_project_id, map)
        };

        Ok(Self {
            state: RwLock::new(IamState {
                root_project_id: effective_root_id,
                projects,
                in_flight_creations: HashMap::new(),
                last_commit_stamp: HashMap::new(),
            }),
            tokens_by_digest,
            token_digest_by_id,
            project_permissions,
            store,
            metrics: IamMetrics::default(),
        })
    }

    /// File path of the backing SQLite WAL database, or `None` when running in `:memory:` mode.
    pub fn db_path(&self) -> Option<&Path> {
        self.store.as_ref().and_then(SqliteIamStore::db_path)
    }

    /// Query active SQLite `PRAGMA journal_mode;` (`Some("wal")` on file-backed stores).
    pub fn journal_mode(&self) -> ApiResult<Option<String>> {
        self.store
            .as_ref()
            .map(SqliteIamStore::journal_mode)
            .transpose()
    }

    /// Snapshot atomic IAM metrics (auth failures and quota rejections) for `/metrics`.
    pub fn metrics_snapshot(&self) -> IamMetricsSnapshot {
        self.metrics.snapshot()
    }

    pub(crate) fn record_auth_failure(&self, reason: &str) {
        self.metrics.record_auth_failure(reason);
    }

    /// Root project identifier configured at bootstrap (default `"root"`).
    pub fn root_project_id(&self) -> String {
        self.state.read().root_project_id.clone()
    }

    /// Authenticate a raw bearer token (`401 UNAUTHORIZED` if missing, unknown, or expired).
    ///
    /// Reads only `tokens_by_digest` and `project_permissions` without acquiring `state` or
    /// touching SQLite, preserving `O(1)` lock-free data-plane speed.
    pub fn authenticate(&self, raw_token: &str) -> ApiResult<AuthContext> {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            self.metrics.record_auth_failure("empty_token");
            tracing::warn!(
                reason = "empty_token",
                "IAM bearer token authentication failed"
            );
            return Err(ApiError::unauthorized("empty bearer token"));
        }
        let digest = hash_token(trimmed);
        let Some(mut auth) = self.tokens_by_digest.get(&digest).map(|e| e.value().clone()) else {
            self.metrics.record_auth_failure("invalid_token");
            tracing::warn!(
                reason = "invalid_token",
                "IAM bearer token authentication failed"
            );
            return Err(ApiError::unauthorized("invalid bearer token"));
        };
        if auth.is_expired(now_epoch_ms()) {
            self.metrics.record_auth_failure("expired_token");
            tracing::warn!(
                reason = "expired_token",
                token_id = %auth.token_id,
                project_id = %auth.project_id,
                principal = %auth.principal,
                "IAM bearer token authentication failed: token expired"
            );
            return Err(ApiError::unauthorized("bearer token has expired"));
        }
        let Some(proj_perms) = self.project_permissions.get(&auth.project_id) else {
            self.metrics.record_auth_failure("missing_project");
            tracing::warn!(
                reason = "missing_project",
                token_id = %auth.token_id,
                project_id = %auth.project_id,
                "IAM bearer token authentication failed: bound project missing"
            );
            return Err(ApiError::unauthorized(format!(
                "project '{}' bound to token no longer exists",
                auth.project_id
            )));
        };
        auth.permissions = auth
            .permissions
            .intersection(proj_perms.value())
            .copied()
            .collect();
        Ok(auth)
    }

    /// Returns `true` iff `ancestor_id == target_id` or `ancestor_id` is an ancestor of `target_id`.
    pub fn is_ancestor_or_self(&self, ancestor_id: &str, target_id: &str) -> bool {
        let guard = self.state.read();
        is_ancestor_or_self_locked(&guard, ancestor_id, target_id)
    }

    /// Returns `None` if `caller` belongs to the bootstrap root project (unrestricted cluster-wide
    /// visibility), or `Some(subtree_ids)` containing `caller.project_id` and every descendant project.
    pub fn authorized_project_subtree(&self, caller: &AuthContext) -> Option<BTreeSet<String>> {
        let guard = self.state.read();
        if caller.project_id == guard.root_project_id {
            return None;
        }
        let mut out = BTreeSet::new();
        let mut stack = vec![caller.project_id.clone()];
        while let Some(pid) = stack.pop() {
            if out.insert(pid.clone()) {
                if let Some(proj) = guard.projects.get(&pid) {
                    for cid in &proj.children_ids {
                        stack.push(cid.clone());
                    }
                }
            }
        }
        Some(out)
    }

    /// Verify that `caller` has visibility and management access to `target_project_id`.
    ///
    /// The bootstrap root project retains cluster-wide visibility even for legacy `project_id`
    /// tags encountered on live edge sandboxes after a cold control-plane restart.
    pub fn check_project_access(
        &self,
        caller: &AuthContext,
        target_project_id: &str,
    ) -> ApiResult<Option<Project>> {
        let guard = self.state.read();
        if let Some(proj) = guard.projects.get(target_project_id) {
            if is_ancestor_or_self_locked(&guard, &caller.project_id, target_project_id) {
                return Ok(Some(proj.clone()));
            }
            self.metrics.record_auth_failure("forbidden");
            tracing::warn!(
                reason = "forbidden",
                principal = %caller.principal,
                caller_project_id = %caller.project_id,
                target_project_id = %target_project_id,
                "IAM project scope access denied"
            );
            return Err(ApiError::forbidden(format!(
                "principal '{}' in project '{}' cannot access project '{}'",
                caller.principal, caller.project_id, target_project_id
            )));
        }
        if caller.project_id == guard.root_project_id {
            return Ok(None);
        }
        Err(ApiError::not_found(format!(
            "project '{target_project_id}' not found"
        )))
    }
}

#[cfg(test)]
mod tests;
