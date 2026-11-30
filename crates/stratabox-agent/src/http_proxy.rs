//! In-sandbox localhost HTTP proxy (`HttpProxy`).
//!
//! Uses `reqwest::Client::builder().no_proxy()` so sandbox-internal `127.0.0.1` and `localhost`
//! endpoints are always contacted directly regardless of ambient proxy environment variables.
//! A single process-wide client is initialized lazily on first request so sessions that never
//! invoke `HttpProxy` pay no TLS or connection-pool startup cost.

use reqwest::header::{HeaderName, HeaderValue};
use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::Duration;
use stratabox_proto::{ApiError, ApiResult, HttpProxyRequest, HttpProxyResponse};

/// Maximum response body buffered by `HttpProxy` (32 MiB raw -> ~42.7 MiB base64 < 64 MiB RPC cap).
pub const MAX_HTTP_BODY_BYTES: usize = 32 * 1024 * 1024;

static SHARED_HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn shared_http_client() -> ApiResult<&'static reqwest::Client> {
    if let Some(client) = SHARED_HTTP_CLIENT.get() {
        return Ok(client);
    }
    let built = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::limited(10))
        .build()
        .map_err(|e| ApiError::internal(format!("failed building HTTP proxy client: {e}")))?;
    let _ = SHARED_HTTP_CLIENT.set(built);
    Ok(SHARED_HTTP_CLIENT
        .get()
        .expect("SHARED_HTTP_CLIENT initialized"))
}

#[derive(Clone, Default)]
pub struct SandboxHttpProxy {
    _priv: (),
}

impl SandboxHttpProxy {
    pub fn new() -> ApiResult<Self> {
        Ok(Self { _priv: () })
    }

    pub async fn execute(&self, req: HttpProxyRequest) -> ApiResult<HttpProxyResponse> {
        let method_trimmed = req.method.trim();
        if method_trimmed.is_empty() {
            return Err(ApiError::invalid_argument("HTTP method must not be empty"));
        }
        let method = reqwest::Method::from_bytes(method_trimmed.to_ascii_uppercase().as_bytes())
            .map_err(|e| {
                ApiError::invalid_argument(format!("invalid HTTP method '{}': {e}", req.method))
            })?;

        let parsed_url = reqwest::Url::parse(&req.url).map_err(|e| {
            ApiError::invalid_argument(format!("invalid HTTP URL '{}': {e}", req.url))
        })?;
        if !matches!(parsed_url.scheme(), "http" | "https") {
            return Err(ApiError::invalid_argument(format!(
                "unsupported URL scheme '{}' (expected http or https)",
                parsed_url.scheme()
            )));
        }

        let body_bytes = req.decode_body().map_err(|e| {
            ApiError::invalid_argument(format!("invalid base64 HTTP request body: {e}"))
        })?;

        let client = shared_http_client()?;
        let timeout_dur = Duration::from_millis(req.timeout_ms.max(1));
        let mut builder = client.request(method, parsed_url).timeout(timeout_dur);

        for (k, v) in &req.headers {
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|e| {
                ApiError::invalid_argument(format!("invalid HTTP header name '{k}': {e}"))
            })?;
            let val = HeaderValue::from_str(v).map_err(|e| {
                ApiError::invalid_argument(format!("invalid HTTP header value for '{k}': {e}"))
            })?;
            builder = builder.header(name, val);
        }

        if let Some(body) = body_bytes {
            builder = builder.body(body);
        }

        let url_for_err = req.url.clone();
        let timeout_ms = req.timeout_ms;

        let timed = tokio::time::timeout(timeout_dur, async move {
            let mut resp = builder.send().await.map_err(|e| {
                if e.is_timeout() {
                    ApiError::timeout(format!(
                        "HTTP proxy request to '{}' timed out after {}ms: {e}",
                        req.url, req.timeout_ms
                    ))
                } else {
                    ApiError::internal(format!("HTTP proxy request to '{}' failed: {e}", req.url))
                }
            })?;

            let status = resp.status().as_u16();
            let mut headers = BTreeMap::new();
            for (name, value) in resp.headers() {
                let key = name.as_str().to_string();
                let val_str = String::from_utf8_lossy(value.as_bytes()).into_owned();
                headers
                    .entry(key)
                    .and_modify(|existing: &mut String| {
                        existing.push_str(", ");
                        existing.push_str(&val_str);
                    })
                    .or_insert(val_str);
            }

            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| {
                if e.is_timeout() {
                    ApiError::timeout(format!(
                        "reading HTTP response body from '{}' timed out: {e}",
                        req.url
                    ))
                } else {
                    ApiError::internal(format!(
                        "reading HTTP response body from '{}' failed: {e}",
                        req.url
                    ))
                }
            })? {
                if body.len().saturating_add(chunk.len()) > MAX_HTTP_BODY_BYTES {
                    return Err(ApiError::invalid_argument(format!(
                        "HTTP response body from '{}' exceeds max size ({MAX_HTTP_BODY_BYTES} bytes)",
                        req.url
                    )));
                }
                body.extend_from_slice(&chunk);
            }

            Ok(HttpProxyResponse::from_parts(status, headers, &body))
        })
        .await;

        match timed {
            Ok(inner) => inner,
            Err(_) => Err(ApiError::timeout(format!(
                "HTTP proxy request to '{url_for_err}' timed out after {timeout_ms}ms"
            ))),
        }
    }
}
