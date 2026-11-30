//! Parameterized IAM domain persistence queries (`iam_meta`, `iam_projects`, `iam_tokens`) for
//! [`super::SqliteIamStore`].

use super::conn::{SqliteConn, TxGuard};
use super::{LoadedIamSnapshot, PersistedTokenRecord, SqliteIamStore};
use crate::iam::TokenDigest;
use std::collections::{BTreeSet, HashMap};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::iam::{AuthContext, Permission, Project, ProjectQuotas, ProjectUsage};

impl SqliteIamStore {
    /// Load all persisted IAM projects (reconstructing `children_ids` in creation `rowid` order)
    /// and all non-revoked bearer token digests.
    pub(in crate::iam) fn load_all(&self) -> ApiResult<LoadedIamSnapshot> {
        let conn = self.conn.lock();

        let root_project_id = {
            let mut stmt = conn.prepare("SELECT value FROM iam_meta WHERE key = ?1 LIMIT 1;")?;
            stmt.bind_text(1, "root_project_id")?;
            if stmt.step_row()? {
                stmt.column_text_opt(0)?
            } else {
                None
            }
        };

        let mut projects = HashMap::new();
        let mut parent_child_edges: Vec<(String, String)> = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT project_id, parent_id, display_name, permissions_json, quotas_json, created_at_ms \
                 FROM iam_projects ORDER BY rowid ASC;",
            )?;
            while stmt.step_row()? {
                let project_id = stmt.column_text_req(0)?;
                let parent_project_id = stmt.column_text_opt(1)?;
                let name = stmt.column_text_req(2)?;
                let perms_raw = stmt.column_text_req(3)?;
                let quotas_raw = stmt.column_text_req(4)?;
                let created_at_ms = stmt.column_u64_bits(5);

                let permissions: BTreeSet<Permission> =
                    serde_json::from_str(&perms_raw).map_err(|e| {
                        ApiError::internal(format!(
                            "corrupt permissions_json for project '{project_id}': {e}"
                        ))
                    })?;
                let quotas: ProjectQuotas = serde_json::from_str(&quotas_raw).map_err(|e| {
                    ApiError::internal(format!(
                        "corrupt quotas_json for project '{project_id}': {e}"
                    ))
                })?;

                if let Some(ref pid) = parent_project_id {
                    parent_child_edges.push((pid.clone(), project_id.clone()));
                }

                projects.insert(
                    project_id.clone(),
                    Project {
                        project_id,
                        name,
                        parent_project_id,
                        children_ids: Vec::new(),
                        permissions,
                        quotas,
                        self_usage: ProjectUsage::default(),
                        created_at_ms,
                    },
                );
            }
        }

        for (parent_id, child_id) in parent_child_edges {
            if let Some(parent) = projects.get_mut(&parent_id) {
                parent.children_ids.push(child_id);
            }
        }

        let mut active_tokens = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT token_hash, token_id, token_prefix, project_id, principal, scopes_json, \
                        created_at_ms, expires_at_ms \
                 FROM iam_tokens WHERE revoked_at_ms IS NULL ORDER BY rowid ASC;",
            )?;
            while stmt.step_row()? {
                let hash_hex = stmt.column_text_req(0)?;
                let token_hash = TokenDigest::from_hex(&hash_hex).ok_or_else(|| {
                    ApiError::internal("corrupt non-hex SHA-256 token_hash in iam_tokens")
                })?;
                let token_id = stmt.column_text_req(1)?;
                let token_prefix = stmt.column_text_req(2)?;
                let project_id = stmt.column_text_req(3)?;
                let principal = stmt.column_text_req(4)?;
                let scopes_raw = stmt.column_text_req(5)?;
                let created_at_ms = stmt.column_u64_bits(6);
                let expires_at_ms = stmt.column_opt_u64_bits(7);

                let permissions: BTreeSet<Permission> =
                    serde_json::from_str(&scopes_raw).map_err(|e| {
                        ApiError::internal(format!(
                            "corrupt scopes_json for token '{token_id}': {e}"
                        ))
                    })?;

                active_tokens.push(PersistedTokenRecord {
                    token_hash,
                    token_prefix,
                    auth: AuthContext {
                        token_id,
                        principal,
                        project_id,
                        permissions,
                        expires_at_ms,
                    },
                    created_at_ms,
                });
            }
        }

        Ok(LoadedIamSnapshot {
            root_project_id,
            projects,
            active_tokens,
        })
    }

    /// Transactionally bootstrap a brand-new root project and bootstrap bearer token.
    pub(in crate::iam) fn bootstrap_root(
        &self,
        root_project: &Project,
        root_token_record: &PersistedTokenRecord,
    ) -> ApiResult<()> {
        let mut conn = self.conn.lock();
        let tx = TxGuard::begin(&mut conn)?;

        {
            let mut meta_stmt = tx.conn.prepare(
                "INSERT INTO iam_meta (key, value) VALUES (?1, ?2) \
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
            )?;
            meta_stmt.bind_text(1, "root_project_id")?;
            meta_stmt.bind_text(2, &root_project.project_id)?;
            meta_stmt.step_done()?;
        }

        insert_project_row(tx.conn, root_project)?;
        insert_token_row(tx.conn, root_token_record)?;

        tx.commit()
    }

    /// Rotate or seed the bootstrap root token if `IamConfig::root_token` changed across restarts.
    pub(in crate::iam) fn upsert_bootstrap_token(
        &self,
        record: &PersistedTokenRecord,
    ) -> ApiResult<()> {
        let mut conn = self.conn.lock();
        let tx = TxGuard::begin(&mut conn)?;
        {
            let mut del_stmt = tx
                .conn
                .prepare("DELETE FROM iam_tokens WHERE token_id = ?1;")?;
            del_stmt.bind_text(1, &record.auth.token_id)?;
            del_stmt.step_done()?;
        }
        insert_token_row(tx.conn, record)?;
        tx.commit()
    }

    /// Transactionally persist a new child project and its optional initial bearer token.
    pub(in crate::iam) fn insert_project_and_optional_token(
        &self,
        project: &Project,
        initial_token: Option<&PersistedTokenRecord>,
    ) -> ApiResult<()> {
        let mut conn = self.conn.lock();
        let tx = TxGuard::begin(&mut conn)?;
        insert_project_row(tx.conn, project)?;
        if let Some(tok) = initial_token {
            insert_token_row(tx.conn, tok)?;
        }
        tx.commit()
    }

    /// Persist updated `ProjectQuotas` for an existing project.
    pub(in crate::iam) fn update_project_quotas(
        &self,
        project_id: &str,
        quotas: &ProjectQuotas,
        updated_at_ms: u64,
    ) -> ApiResult<()> {
        let quotas_json = serde_json::to_string(quotas)
            .map_err(|e| ApiError::internal(format!("failed serializing quotas_json: {e}")))?;
        let mut conn = self.conn.lock();
        let tx = TxGuard::begin(&mut conn)?;
        {
            let mut stmt = tx.conn.prepare(
                "UPDATE iam_projects SET quotas_json = ?1, updated_at_ms = ?2 WHERE project_id = ?3;",
            )?;
            stmt.bind_text(1, &quotas_json)?;
            stmt.bind_u64_bits(2, updated_at_ms)?;
            stmt.bind_text(3, project_id)?;
            stmt.step_done()?;
        }
        tx.commit()
    }

    /// Persist a newly issued scoped bearer token (storing only its SHA-256 hex digest).
    pub(in crate::iam) fn insert_token(&self, record: &PersistedTokenRecord) -> ApiResult<()> {
        let mut conn = self.conn.lock();
        let tx = TxGuard::begin(&mut conn)?;
        insert_token_row(tx.conn, record)?;
        tx.commit()
    }

    /// Mark a token revoked in SQLite (`revoked_at_ms = ?1`).
    pub(in crate::iam) fn mark_token_revoked(
        &self,
        token_id: &str,
        revoked_at_ms: u64,
    ) -> ApiResult<()> {
        let mut conn = self.conn.lock();
        let tx = TxGuard::begin(&mut conn)?;
        {
            let mut stmt = tx.conn.prepare(
                "UPDATE iam_tokens SET revoked_at_ms = ?1 \
                 WHERE token_id = ?2 AND revoked_at_ms IS NULL;",
            )?;
            stmt.bind_u64_bits(1, revoked_at_ms)?;
            stmt.bind_text(2, token_id)?;
            stmt.step_done()?;
        }
        tx.commit()
    }

    #[cfg(test)]
    pub(super) fn raw_token_hashes_and_columns(
        &self,
    ) -> ApiResult<Vec<(String, String, Option<u64>)>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("SELECT token_hash, token_id, revoked_at_ms FROM iam_tokens ORDER BY rowid ASC;")?;
        let mut out = Vec::new();
        while stmt.step_row()? {
            out.push((
                stmt.column_text_req(0)?,
                stmt.column_text_req(1)?,
                stmt.column_opt_u64_bits(2),
            ));
        }
        Ok(out)
    }
}

fn insert_project_row(conn: &SqliteConn, project: &Project) -> ApiResult<()> {
    let perms_json = serde_json::to_string(&project.permissions)
        .map_err(|e| ApiError::internal(format!("failed serializing permissions_json: {e}")))?;
    let quotas_json = serde_json::to_string(&project.quotas)
        .map_err(|e| ApiError::internal(format!("failed serializing quotas_json: {e}")))?;

    let mut stmt = conn.prepare(
        "INSERT INTO iam_projects \
            (project_id, parent_id, display_name, permissions_json, quotas_json, created_at_ms, updated_at_ms) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7);",
    )?;
    stmt.bind_text(1, &project.project_id)?;
    stmt.bind_opt_text(2, project.parent_project_id.as_deref())?;
    stmt.bind_text(3, &project.name)?;
    stmt.bind_text(4, &perms_json)?;
    stmt.bind_text(5, &quotas_json)?;
    stmt.bind_u64_bits(6, project.created_at_ms)?;
    stmt.bind_u64_bits(7, project.created_at_ms)?;
    stmt.step_done()
}

fn insert_token_row(conn: &SqliteConn, record: &PersistedTokenRecord) -> ApiResult<()> {
    let scopes_json = serde_json::to_string(&record.auth.permissions)
        .map_err(|e| ApiError::internal(format!("failed serializing scopes_json: {e}")))?;
    let hash_hex = record.token_hash.to_hex();

    let mut stmt = conn.prepare(
        "INSERT INTO iam_tokens \
            (token_hash, token_id, token_prefix, project_id, principal, scopes_json, created_at_ms, expires_at_ms, revoked_at_ms) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL);",
    )?;
    stmt.bind_text(1, &hash_hex)?;
    stmt.bind_text(2, &record.auth.token_id)?;
    stmt.bind_text(3, &record.token_prefix)?;
    stmt.bind_text(4, &record.auth.project_id)?;
    stmt.bind_text(5, &record.auth.principal)?;
    stmt.bind_text(6, &scopes_json)?;
    stmt.bind_u64_bits(7, record.created_at_ms)?;
    stmt.bind_opt_u64_bits(8, record.auth.expires_at_ms)?;
    stmt.step_done()
}
