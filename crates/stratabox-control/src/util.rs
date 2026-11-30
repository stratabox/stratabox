//! Shared HTTP client, authentication header extraction, and Axum JSON envelope helpers.

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{FromRequest, FromRequestParts, Query, Request};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap};
use axum::Json;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Duration;
use stratabox_proto::error::{ApiError, ApiResult, ErrorCode};
use stratabox_proto::now_epoch_ms;
use uuid::Uuid;

static PROCESS_BOOT_ID: OnceLock<u128> = OnceLock::new();
static MONOTONIC_CAUSAL_TICK: AtomicU64 = AtomicU64::new(1);

/// Hybrid monotonic + wall-clock causal stamp preventing `Watcher` fleet polls that started
/// *before* a sandbox `commit_reservation` from overwriting that newly committed reservation.
///
/// - Within the same OS process (`boot_id` matches), `tick` provides strict total ordering even
///   when poll start and commit occur within the same wall-clock millisecond.
/// - Across separate OS processes (`RemoteHttp` microservices), `epoch_ms` falls back to safe
///   millisecond causal comparison (`self.epoch_ms >= poll_started.epoch_ms`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalStamp {
    pub boot_id: u128,
    pub tick: u64,
    pub epoch_ms: u64,
}

impl CausalStamp {
    pub fn now() -> Self {
        let boot_id = *PROCESS_BOOT_ID.get_or_init(|| Uuid::new_v4().as_u128());
        let tick = MONOTONIC_CAUSAL_TICK.fetch_add(1, Ordering::SeqCst);
        Self {
            boot_id,
            tick,
            epoch_ms: now_epoch_ms(),
        }
    }

    /// Returns `true` if `self` (e.g. a project's `last_commit_stamp`) happened during or after
    /// `poll_started`, meaning `poll_started`'s snapshot may predate the commit and must not
    /// clobber that project's usage downward.
    pub fn committed_during_or_after(&self, poll_started: &Self) -> bool {
        if self.boot_id == poll_started.boot_id {
            self.tick >= poll_started.tick
        } else {
            self.epoch_ms >= poll_started.epoch_ms
        }
    }
}

/// Build a `reqwest::Client` with `.no_proxy()` unconditionally enabled so host `HTTP_PROXY`
/// environment variables never intercept cluster-local calls to `127.0.0.1` edge daemons.
pub fn build_http_client(timeout: Option<Duration>) -> reqwest::Client {
    let mut builder = reqwest::Client::builder().no_proxy();
    if let Some(t) = timeout {
        builder = builder.timeout(t);
    }
    builder
        .build()
        .expect("build no-proxy reqwest::Client for stratabox-control")
}

/// Extract required `Authorization: Bearer <token>` from HTTP headers (`401 UNAUTHORIZED` if missing).
pub fn extract_bearer_token(headers: &HeaderMap) -> ApiResult<String> {
    match maybe_extract_bearer_token(headers)? {
        Some(tok) => Ok(tok),
        None => Err(ApiError::unauthorized(
            "missing Authorization: Bearer <token> header",
        )),
    }
}

/// Extract optional `Authorization: Bearer <token>` header.
///
/// Returns `Ok(None)` when no `Authorization` header is present (used on internal routes that
/// accept optional Bearer auth), or `Err(401 UNAUTHORIZED)` if an `Authorization` header is
/// present but malformed or empty.
pub(crate) fn maybe_extract_bearer_token(headers: &HeaderMap) -> ApiResult<Option<String>> {
    let Some(raw_val) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let s = raw_val
        .to_str()
        .map_err(|_| ApiError::unauthorized("Authorization header contains non-ASCII bytes"))?
        .trim();
    if s.is_empty() {
        return Err(ApiError::unauthorized("empty Authorization header"));
    }
    let Some((scheme, rest)) = s.split_once(char::is_whitespace) else {
        return Err(ApiError::unauthorized(
            "Authorization header must use 'Bearer <token>' scheme",
        ));
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(ApiError::unauthorized(format!(
            "unsupported Authorization scheme '{scheme}', expected 'Bearer'"
        )));
    }
    let token = rest.trim();
    if token.is_empty() {
        return Err(ApiError::unauthorized("empty bearer token"));
    }
    Ok(Some(token.to_string()))
}

/// Canonical `GET /healthz` handler shared by all control-plane routers.
pub(crate) async fn healthz_handler() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

/// Axum JSON body extractor converting deserialization rejections into `400 INVALID_ARGUMENT`
/// `ApiError` JSON envelopes.
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(val)) => Ok(Self(val)),
            Err(rejection) => {
                let msg = match rejection {
                    JsonRejection::JsonDataError(e) => {
                        format!("invalid JSON payload: {}", e.body_text())
                    }
                    JsonRejection::JsonSyntaxError(e) => {
                        format!("malformed JSON syntax: {}", e.body_text())
                    }
                    JsonRejection::MissingJsonContentType(e) => e.body_text(),
                    JsonRejection::BytesRejection(e) => e.body_text(),
                    other => other.body_text(),
                };
                Err(ApiError::invalid_argument(msg))
            }
        }
    }
}

/// Axum query-string extractor converting deserialization rejections into `400 INVALID_ARGUMENT`
/// `ApiError` JSON envelopes.
pub(crate) struct ApiQuery<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiQuery<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(val)) => Ok(Self(val)),
            Err(rejection) => {
                let msg = match rejection {
                    QueryRejection::FailedToDeserializeQueryString(e) => {
                        format!("invalid query parameters: {}", e.body_text())
                    }
                    other => other.body_text(),
                };
                Err(ApiError::invalid_argument(msg))
            }
        }
    }
}

/// Decode an upstream HTTP response (`edge` or remote control microservice) into `T` or `ApiError`.
pub(crate) async fn decode_upstream_response<T: DeserializeOwned>(
    resp: reqwest::Response,
    edge_id: Option<&str>,
) -> ApiResult<T> {
    let status = resp.status();
    let status_u16 = status.as_u16();
    let bytes = resp.bytes().await.map_err(|e| {
        let mut err = if e.is_timeout() {
            ApiError::timeout(format!("timed out reading upstream response body: {e}"))
        } else {
            ApiError::internal(format!("failed reading upstream response body: {e}"))
        };
        if let Some(eid) = edge_id {
            err = err.with_edge_id(eid);
        }
        err
    })?;

    if status.is_success() {
        serde_json::from_slice::<T>(&bytes).map_err(|e| {
            let mut err = ApiError::internal(format!("invalid upstream JSON response: {e}"));
            if let Some(eid) = edge_id {
                err = err.with_edge_id(eid);
            }
            err
        })
    } else if let Ok(mut api_err) = serde_json::from_slice::<ApiError>(&bytes) {
        if api_err.edge_id.is_none() {
            if let Some(eid) = edge_id {
                api_err = api_err.with_edge_id(eid);
            }
        }
        Err(api_err)
    } else {
        let code = ErrorCode::from_http_status(status_u16);
        let body_text = String::from_utf8_lossy(&bytes).trim().to_string();
        let msg = if body_text.is_empty() {
            format!("upstream HTTP {status_u16}")
        } else {
            body_text
        };
        let mut err = ApiError::new(code, msg);
        if let Some(eid) = edge_id {
            err = err.with_edge_id(eid);
        }
        Err(err)
    }
}

/// Map a `reqwest::Error` encountered when calling an `edge` daemon into a canonical `ApiError`.
///
/// When `treat_connect_as_exhausted` is `true` (used during initial placement on `POST /v1/sandboxes`
/// and `POST /v1/fncall/invoke`), connection failures map to `503 RESOURCE_EXHAUSTED` so `ApiServer`
/// excludes the unreachable node and retries another candidate.
pub(crate) fn map_edge_transport_error(
    err: reqwest::Error,
    edge_id: &str,
    treat_connect_as_exhausted: bool,
) -> ApiError {
    if err.is_timeout() {
        ApiError::timeout(format!("request to edge '{edge_id}' timed out: {err}"))
            .with_edge_id(edge_id)
    } else if err.is_connect() && treat_connect_as_exhausted {
        ApiError::resource_exhausted(format!("edge '{edge_id}' unreachable: {err}"))
            .with_edge_id(edge_id)
    } else if err.is_connect() {
        ApiError::sandbox_failed(format!("owning edge '{edge_id}' unreachable: {err}"))
            .with_edge_id(edge_id)
    } else {
        ApiError::internal(format!("transport error talking to edge '{edge_id}': {err}"))
            .with_edge_id(edge_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn bearer_header_parsing_cases() {
        let empty = HeaderMap::new();
        assert_eq!(
            extract_bearer_token(&empty).unwrap_err().code,
            ErrorCode::Unauthorized
        );
        assert_eq!(maybe_extract_bearer_token(&empty).unwrap(), None);

        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer   stratabox-root-token  "),
        );
        assert_eq!(
            extract_bearer_token(&ok_headers).unwrap(),
            "stratabox-root-token"
        );

        let mut lower_headers = HeaderMap::new();
        lower_headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bearer tok-abc"),
        );
        assert_eq!(extract_bearer_token(&lower_headers).unwrap(), "tok-abc");

        let mut basic_headers = HeaderMap::new();
        basic_headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic dXNlcjpwYXNz"),
        );
        assert_eq!(
            extract_bearer_token(&basic_headers).unwrap_err().code,
            ErrorCode::Unauthorized
        );
    }
}
