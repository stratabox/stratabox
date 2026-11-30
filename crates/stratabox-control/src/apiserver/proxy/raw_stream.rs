//! Direct-Edge HMAC-SHA256 transfer ticket signing and zero-copy `O(1)`-RAM raw byte-stream
//! passthrough (`proxy_sandbox_raw_stream`) on `ApiServer`.

use super::extract_forwarded_edge_headers;
use crate::apiserver::ApiServer;
use crate::util::{decode_upstream_response, map_edge_transport_error};
use axum::body::Body;
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::StatusCode;
use axum::response::Response;
use futures::StreamExt;
use std::io;
use std::time::Duration;
use stratabox_proto::constants::{
    DEFAULT_TRANSFER_HMAC_SECRET, DEFAULT_TRANSFER_TICKET_TTL_SECS, ENV_TRANSFER_HMAC_SECRET,
    HEADER_TRANSFER_TICKET,
};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::iam::Permission;
use stratabox_proto::models::{TransferTicketClaims, TransferTicketScope};
use stratabox_proto::{now_epoch_ms, routes};

impl ApiServer {
    pub(in crate::apiserver) fn effective_transfer_hmac_secret(&self) -> String {
        if self.config.transfer_hmac_secret != DEFAULT_TRANSFER_HMAC_SECRET
            && !self.config.transfer_hmac_secret.is_empty()
        {
            return self.config.transfer_hmac_secret.clone();
        }
        std::env::var(ENV_TRANSFER_HMAC_SECRET)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.config.transfer_hmac_secret.clone())
    }

    /// Sign a `sbxt1.<claims_b64url>.<hmac_sha256_hex>` Direct-Edge transfer ticket matching
    /// `stratabox_edge::ticket::verify_transfer_ticket_with_secret`.
    pub(in crate::apiserver) fn sign_transfer_ticket(
        &self,
        sandbox_id: &str,
        expires_at_ms: u64,
        scope: TransferTicketScope,
    ) -> ApiResult<String> {
        let claims = TransferTicketClaims {
            v: 1,
            sid: sandbox_id.to_string(),
            exp: expires_at_ms,
            scope,
        };
        let claims_json = serde_json::to_vec(&claims)
            .map_err(|e| ApiError::internal(format!("failed serializing ticket claims: {e}")))?;
        let payload_b64 = base64url_nopad_encode(&claims_json);
        let signing_input = format!("stratabox-transfer-v1.{payload_b64}");
        let secret = self.effective_transfer_hmac_secret();
        let sig_hex =
            stratabox_proto::crypto::hmac_sha256_hex(secret.as_bytes(), signing_input.as_bytes());
        Ok(format!("sbxt1.{payload_b64}.{sig_hex}"))
    }

    /// Zero-copy `O(1)`-RAM byte-stream passthrough for sandbox data-plane routes.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::apiserver) async fn proxy_sandbox_raw_stream(
        &self,
        method: reqwest::Method,
        headers: &HeaderMap,
        required_permission: Option<Permission>,
        sandbox_id: &str,
        public_path_and_query: &str,
        default_content_type: &'static str,
        body: Body,
        timeout_override: Option<Duration>,
    ) -> ApiResult<Response> {
        let token = self.extract_bearer_or_record(headers)?;
        let (auth, edge_id, endpoint) = self
            .authorize_sandbox_access(&token, required_permission, sandbox_id)
            .await?;
        let url = routes::to_edge_url(&endpoint, public_path_and_query);

        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(default_content_type);

        let mut builder = self
            .http_client
            .request(method.clone(), &url)
            .header(header::CONTENT_TYPE, content_type);

        if let Some(len_hv) = headers.get(header::CONTENT_LENGTH) {
            if let Ok(len_str) = len_hv.to_str() {
                builder = builder.header(header::CONTENT_LENGTH, len_str);
            }
        }
        if let Some(existing_ticket) = headers
            .get(HEADER_TRANSFER_TICKET)
            .and_then(|v| v.to_str().ok())
        {
            builder = builder.header(HEADER_TRANSFER_TICKET, existing_ticket);
        } else if let Ok(internal_ticket) = self.sign_transfer_ticket(
            sandbox_id,
            now_epoch_ms().saturating_add(DEFAULT_TRANSFER_TICKET_TTL_SECS * 1_000),
            TransferTicketScope::ReadWrite,
        ) {
            builder = builder.header(HEADER_TRANSFER_TICKET, internal_ticket);
        }

        if let Some(t) = timeout_override {
            builder = builder.timeout(t);
        }

        let upstream_resp = if matches!(method, reqwest::Method::GET | reqwest::Method::HEAD) {
            builder.send().await
        } else {
            let stream_body = reqwest::Body::wrap_stream(body.into_data_stream());
            builder.body(stream_body).send().await
        }
        .map_err(|e| {
            let err = map_edge_transport_error(e, &edge_id, false);
            tracing::warn!(
                sandbox_id = %sandbox_id,
                edge_id = %edge_id,
                project_id = %auth.project_id,
                status = err.code.http_status_u16(),
                error = %err.message,
                "edge raw stream proxy transport error"
            );
            err
        })?;

        if !upstream_resp.status().is_success() {
            let err = decode_upstream_response::<serde_json::Value>(upstream_resp, Some(&edge_id))
                .await
                .unwrap_err();
            return Err(err);
        }

        let status =
            StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::OK);
        let mut out_headers = extract_forwarded_edge_headers(upstream_resp.headers());
        let is_chunked = upstream_resp
            .headers()
            .get(header::TRANSFER_ENCODING)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.to_ascii_lowercase().contains("chunked"));

        if let Some(ct) = upstream_resp.headers().get(header::CONTENT_TYPE) {
            if let Ok(hv) = HeaderValue::from_bytes(ct.as_bytes()) {
                out_headers.insert(header::CONTENT_TYPE, hv);
            }
        }
        if !is_chunked {
            if let Some(cl) = upstream_resp.headers().get(header::CONTENT_LENGTH) {
                if let Ok(hv) = HeaderValue::from_bytes(cl.as_bytes()) {
                    out_headers.insert(header::CONTENT_LENGTH, hv);
                }
            }
        }
        for (name, val) in upstream_resp.headers() {
            let name_str = name.as_str();
            if name_str.starts_with("x-stratabox-") && !out_headers.contains_key(name_str) {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(name_str.as_bytes()),
                    HeaderValue::from_bytes(val.as_bytes()),
                ) {
                    out_headers.insert(hn, hv);
                }
            }
        }

        let stream = upstream_resp
            .bytes_stream()
            .map(|item| item.map_err(io::Error::other));
        let mut resp = Response::new(Body::from_stream(stream));
        *resp.status_mut() = status;
        *resp.headers_mut() = out_headers;
        Ok(resp)
    }
}

fn base64url_nopad_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        }
    }
    out
}
