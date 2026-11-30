//! Bounded-concurrency fleet sandbox listing (`GET /v1/sandboxes`) and batch teardown (`DELETE /v1/sandboxes`).

use crate::apiserver::ApiServer;
use crate::util::ApiQuery;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use futures::stream::{self, StreamExt};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::iam::Permission;
use stratabox_proto::models::{
    BackendKind, BatchStopSandboxesResponse, ListSandboxesQuery, ListSandboxesResponse,
    SandboxInfo, SandboxState, StopSandboxResponse,
};
use stratabox_proto::routes;

const MAX_BATCH_DELETE_CONCURRENCY: usize = 64;

#[derive(Debug, Clone, Default, Deserialize)]
pub(in crate::apiserver) struct DeleteSandboxesQuery {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    all: bool,
    #[serde(default)]
    state: Option<SandboxState>,
    #[serde(default)]
    backend: Option<BackendKind>,
    #[serde(default)]
    task_id: Option<String>,
}

impl ApiServer {
    pub(in crate::apiserver) async fn fanout_list_sandboxes(
        &self,
        query: &ListSandboxesQuery,
        allowed_projects: Option<&BTreeSet<String>>,
    ) -> ApiResult<Vec<SandboxInfo>> {
        let timeout = self.fanout_timeout();
        let lists = self
            .fanout_healthy_edges(|(_edge_id, endpoint)| {
                let client = self.http_client.clone();
                let url = routes::to_edge_url(&endpoint, routes::SANDBOXES);
                let q = query.clone();
                async move {
                    match client.get(&url).query(&q).timeout(timeout).send().await {
                        Ok(resp) if resp.status().is_success() => {
                            resp.json::<ListSandboxesResponse>().await.ok()
                        }
                        _ => None,
                    }
                }
            })
            .await?;

        let mut by_id: BTreeMap<String, SandboxInfo> = BTreeMap::new();
        for list in lists {
            for sbx in list.sandboxes {
                if !query.include_stopped && sbx.state.is_terminal() {
                    continue;
                }
                if let Some(ref pid) = query.project_id {
                    if &sbx.project_id != pid {
                        continue;
                    }
                } else if let Some(allowed) = allowed_projects {
                    if !allowed.contains(&sbx.project_id) {
                        continue;
                    }
                }
                if let Some(st) = query.state {
                    if sbx.state != st {
                        continue;
                    }
                }
                if let Some(bk) = query.backend {
                    if sbx.backend != bk {
                        continue;
                    }
                }
                if let Some(ref tid) = query.task_id {
                    if sbx.task_id.as_deref() != Some(tid.as_str()) {
                        continue;
                    }
                }
                by_id.insert(sbx.sandbox_id.to_string(), sbx);
            }
        }

        let mut sandboxes: Vec<SandboxInfo> = by_id.into_values().collect();
        sandboxes.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| a.sandbox_id.as_str().cmp(b.sandbox_id.as_str()))
        });
        Ok(sandboxes)
    }
}

pub(in crate::apiserver) async fn list_sandboxes(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    ApiQuery(mut query): ApiQuery<ListSandboxesQuery>,
) -> ApiResult<Json<ListSandboxesResponse>> {
    let token = srv.extract_bearer_or_record(&headers)?;
    query.project_id = query
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let allowed_projects = if let Some(ref pid) = query.project_id {
        let _ = srv
            .iam
            .authenticate_and_check(&token, None, Some(pid))
            .await
            .inspect_err(|e| srv.observe_iam_error(e))?;
        None
    } else {
        let (_auth, subtree) = srv
            .iam
            .authorized_project_subtree(&token, None)
            .await
            .inspect_err(|e| srv.observe_iam_error(e))?;
        subtree
    };

    let sandboxes = srv
        .fanout_list_sandboxes(&query, allowed_projects.as_ref())
        .await?;
    Ok(Json(ListSandboxesResponse { sandboxes }))
}

pub(in crate::apiserver) async fn delete_sandboxes(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    ApiQuery(query): ApiQuery<DeleteSandboxesQuery>,
) -> ApiResult<Json<BatchStopSandboxesResponse>> {
    let target_project_id = query
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if target_project_id.is_none() && !query.all {
        return Err(ApiError::invalid_argument(
            "DELETE /v1/sandboxes requires either ?project_id=<id> or ?all=true",
        ));
    }

    let token = srv.extract_bearer_or_record(&headers)?;
    let (auth, allowed_projects) = if let Some(ref pid) = target_project_id {
        let auth = srv
            .iam
            .authenticate_and_check(&token, Some(Permission::Delete), Some(pid))
            .await
            .inspect_err(|e| srv.observe_iam_error(e))?;
        (auth, None)
    } else {
        srv.iam
            .authorized_project_subtree(&token, Some(Permission::Delete))
            .await
            .inspect_err(|e| srv.observe_iam_error(e))?
    };

    let list_query = ListSandboxesQuery {
        project_id: target_project_id,
        state: query.state,
        backend: query.backend,
        task_id: query.task_id,
        include_stopped: false,
    };
    let matching = srv
        .fanout_list_sandboxes(&list_query, allowed_projects.as_ref())
        .await?;

    let outcomes: Vec<(String, ApiResult<StopSandboxResponse>)> =
        stream::iter(matching.into_iter().filter(|sbx| !sbx.state.is_terminal()))
            .map(|sbx| {
                let srv = Arc::clone(&srv);
                let token = token.clone();
                let auth = auth.clone();
                let id = sbx.sandbox_id.to_string();
                async move {
                    let res = srv.delete_sandbox_by_id(&token, &auth, &id).await;
                    (id, res)
                }
            })
            .buffer_unordered(MAX_BATCH_DELETE_CONCURRENCY)
            .collect()
            .await;

    let mut stopped_ids = Vec::new();
    let mut failed = BTreeMap::new();
    for (id, res) in outcomes {
        match res {
            Ok(out) => stopped_ids.push(out.sandbox_id.to_string()),
            Err(err) => {
                failed.insert(id, err.message);
            }
        }
    }
    stopped_ids.sort();
    Ok(Json(BatchStopSandboxesResponse {
        stopped_ids,
        failed,
    }))
}
